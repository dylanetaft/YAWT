/*
 * tests/test_fc_limits.c — flow control and counter accounting over a real handshake.
 *
 * Three things, all of which need a wire to be seen:
 *
 * C_BUGS_ADDRESSED.md #12: the RFC 9000 §4.1 hard-limit checks ran *after*
 * _preemptive_fc_*_rx_limit_check, which may double the very limit it is about to
 * compare against. A peer that writes past the advertised limit therefore gets
 * forgiven — and rewarded with a larger MAX_DATA — instead of closed. Check order
 * is the whole difference between the two behaviors, so this drives an actual
 * handshake and an actual overshoot on the wire.
 *
 * C_BUGS_ADDRESSED.md #38: a write larger than YAWT_Q_STREAM_CHUNK_MAX is split
 * into several STREAM frames by YAWT_q_con_send_stream, and every frame after the
 * first used twice its intended offset. Nothing on the sending side notices; the
 * receiver delivers the first chunk and then waits forever on a gap. The last case
 * here makes exactly one send_stream call for MULTIFRAME bytes, so the library has
 * to do the chunking itself, and then checks what arrived.
 *
 * C_BUGS_ADDRESSED.md #4: tx_count_bytes/rx_count_bytes double-counted as the
 * §8.1 wire meter and the §4.5/§19.9 stream meter, and were zeroed at address
 * validation. The §8.1 wire meter was later removed (mandatory Retry makes it
 * unreachable — see #5); the surviving fc_ fields have no reset. The counter
 * case checks the unit purity and that the seam is lossless.
 *
 * C_BUGS_ADDRESSED.md #3: an honest sender writes more than the advertised
 * window. Frames that fit must go immediately and the remainder must resume
 * after the receiver raises its limit. The over-window cases put the window on
 * a frame boundary so they exercise per-frame admission without depending on
 * partial-frame sends.
 *
 * Single process over real UDP loopback: each case hosts the client (receiver of
 * the test data, whose §4.1 enforcement is under test) and the server (sender) in
 * one process. Every connection is indexed solely by its own locally minted
 * 20-byte CID (no odcid hash table), and con_rx matches connections against the
 * receiving endpoint's role (YAWT_Q_Endpoint_t). The final cases pin that
 * coexistence directly: two clients against one server, and two servers, all in
 * one process.
 *
 * Frame sizing is what makes the ordering observable. The #12 sender splits its
 * stream data into YAWT_Q_STREAM_CHUNK_MAX (1284) byte frames, so a 2568-byte write
 * arrives as one frame ending at 1284 and one ending at 2568. Against a
 * 2000-byte advertised limit with fc_threshold_percent at 75% (1500), the first
 * frame clears both checks and the second crosses both at once. Enforcing first
 * closes with FLOW_CONTROL_ERROR; growing first doubles the limit to 4000 and
 * lets 2568 through.
 *
 * C_BUGS_ADDRESSED.md #11: growth is measured from bytes delivered, not from
 * the highest offset seen. The loss case drops the first data packet on the
 * wire. The tail arrives and sits in the reorder buffer; the limit must not
 * move until the retransmission is delivered.
 *
 * Its own ctest rather than part of yawt_tests: it binds sockets and shells out
 * to openssl, the way the tests/integration python scripts do.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <gnutls/gnutls.h>

#include "quic.h"
#include "err.h"
#include "crypt.h"
#include "quic_connection.h"
#include "impl/quic_types.h"
#include "security.h"

#define CHUNK     1284ULL        /* YAWT_Q_STREAM_CHUNK_MAX, src/quic_connection.c */
#define FC_LIMIT  2000ULL        /* 75% threshold lands at 1500, between the two frames */
#define OVERSHOOT (2 * CHUNK)    /* 2568: crosses the threshold and the limit at once */
#define NEAR      (CHUNK + 316)  /* 1600: past the threshold, inside the limit */
#define EXACT     FC_LIMIT       /* 2000: §4.1 forbids exceeding, not reaching */
#define QUIET     1000ULL        /* below both threshold and limit: nothing should happen */
#define BIG       (1ULL << 20)   /* a limit this test never approaches */
#define MULTIFRAME (2 * CHUNK + 432)  /* 3000: three frames, so the last one is a partial */
#define OVERWINDOW (2 * CHUNK)   /* 2568: first two frames end exactly at the window */

#define MAX_PAIRS 2

typedef struct {
  int closing;
  uint64_t close_code;
  uint64_t conn_limit;      /* local_fc.max_data as the receiver still holds it */
  uint64_t stream_limit;    /* that stream's fc.rx_max_data */
  uint64_t delivered;
  uint64_t rx_next;         /* reassembly position the receiver reached */
  uint64_t rx_highest;      /* highest offset ever — what the peer's frames actually said */
  int offset_discontiguous; /* delivered frames not starting where the previous ended */
  int fc_events;
  int fc_type;
  uint64_t fc_current_limit;
  uint64_t fc_consumed;
  /* Sender-side alerts (the server connection is the writer in these cases). */
  int tx_fc_events;
  int tx_fc_type;                 /* first event */
  uint64_t tx_fc_current_limit;   /* first event */
  uint64_t tx_fc_consumed;        /* first event */
  int tx_fc_last_type;
  uint64_t tx_fc_last_current_limit;
  uint64_t tx_fc_last_consumed;
} Outcome_t;

/* One server endpoint: socket, credentials, and endpoint config. Cases with
 * one server share it across pairs; the two-servers case gives each pair its
 * own. */
typedef struct {
  int fd;
  struct sockaddr_in sa;
  YAWT_Q_Crypto_Cred_t *cred;
  YAWT_Q_Endpoint_t ep;
} Srv_t;

/* Snapshot of the two §4.5 flow-control counters (C_BUGS_ADDRESSED.md #4), taken
 * at EVT_CONNECTED. fc_* must be intact here and must never be reset. */
typedef struct {
  uint64_t fc_rx, fc_tx;
} Counters_t;

static Counters_t _counters(const YAWT_Q_Context_t *con) {
  Counters_t c;
  c.fc_rx = con->stats.fc_rx_bytes;
  c.fc_tx = con->stats.fc_tx_bytes;
  return c;
}

/* One client (receiver) and the server connection paired with it (sender).
 * A server con belongs to the pair whose client address it talks to. */
typedef struct {
  int cli_fd;
  struct sockaddr_in cli_sa;
  YAWT_Q_Crypto_Cred_t *cred;
  YAWT_Q_Endpoint_t ep;
  Srv_t *srv;                     /* server endpoint this client talks to */
  YAWT_Q_Context_t *con;          /* client con; captured from events, NULL once closed/freed */
  int connected;
  uint64_t expect_bytes;
  int split_writes;               /* sender: one con_send_stream per CHUNK, or one call for all */
  int override_limits;            /* sender: lie about peer limits to test receiver enforcement */
  int drop_large_tx;              /* server EVT_TX larger than 1000 bytes is not sent, this many times */
  uint64_t rx_stream_id;
  uint64_t srv_stream_id;         /* stream the server wrote on */
  Outcome_t out;

  YAWT_Q_Context_t *srv_con;      /* server con serving this client; captured from events */
  int srv_connected;
  Counters_t cli_at_conn;         /* counter snapshots at the validation seam */
  Counters_t srv_at_conn;
} Pair_t;

static char g_tmpdir[64];
static char g_cert[128];
static char g_key[128];

static Srv_t g_srvs[MAX_PAIRS];
static int g_nsrv;

static Pair_t g_pairs[MAX_PAIRS];
static int g_npairs;

static uint8_t g_payload[4096];
static int g_failures;
static int g_cases;
static const char *g_case = "?";

static int _open_socket(struct sockaddr_in *sa);

static double _now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void _report(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  printf("FAIL [%s] ", g_case);
  vprintf(fmt, ap);
  printf("\n");
  va_end(ap);
  g_failures++;
}

static void _expect(int cond, const char *fmt, ...) {
  if (cond) return;
  va_list ap;
  va_start(ap, fmt);
  printf("FAIL [%s] ", g_case);
  vprintf(fmt, ap);
  printf("\n");
  va_end(ap);
  g_failures++;
}

/* ------------------------------------------------------------------ */
/* One event handler for every connection in the process               */
/* ------------------------------------------------------------------ */

/* Map a con to its pair. Client cons are captured from their initial EVT_TX
 * via endpoint_user_data. A server con is identified by the address it talks
 * to — each client owns a distinct loopback socket. */
static Pair_t *_pair_for(YAWT_Q_Context_t *con) {
  if (!con) return NULL;
  for (int i = 0; i < g_npairs; i++) {
    if (g_pairs[i].con == con || g_pairs[i].srv_con == con) return &g_pairs[i];
  }
  if (con->peer_addr.addr && con->peer_addr.len == sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *pa = (const struct sockaddr_in *)con->peer_addr.addr;
    for (int i = 0; i < g_npairs; i++) {
      if (pa->sin_port == g_pairs[i].cli_sa.sin_port &&
          pa->sin_addr.s_addr == g_pairs[i].cli_sa.sin_addr.s_addr) {
        return &g_pairs[i];
      }
    }
  }
  return NULL;
}

static void _on_event(YAWT_Q_Context_t *con, YAWT_Q_EventType_t evt, YAWT_Q_EventParam_t param) {
  /* A stateless Retry or INVALID_TOKEN close has con == NULL because no
   * connection exists yet. Route it to the receiving server socket via
   * endpoint_user_data. */
  if (evt == YAWT_Q_EVT_TX && !con) {
    Srv_t *l_srv = (Srv_t *)param.P_EVT_TX.endpoint_user_data;
    if (l_srv) {
      sendto(l_srv->fd, param.P_EVT_TX.buf, param.P_EVT_TX.len, 0,
             (const struct sockaddr *)param.P_EVT_TX.peer->addr, param.P_EVT_TX.peer->len);
    }
    return;
  }

  /* Adopt a newly initiated client connection on its first synchronous EVT_TX. */
  if (evt == YAWT_Q_EVT_TX && con->role == YAWT_Q_ROLE_CLIENT) {
    Pair_t *cp = (Pair_t *)param.P_EVT_TX.endpoint_user_data;
    if (cp && !cp->con) cp->con = con;
  }

  Pair_t *p = _pair_for(con);
  if (!p) return;
  int is_client = (con == p->con);

  switch (evt) {
    case YAWT_Q_EVT_TX: {
      /* A full STREAM chunk is ~1331 bytes on the wire; the 316-byte tail and
       * every ACK are well under this. Dropping only the large one leaves the
       * tail buffered behind a gap, which is the #11 case. */
      if (!is_client && p->drop_large_tx > 0 && param.P_EVT_TX.len > 1000) {
        p->drop_large_tx--;
        break;
      }
      /* Route by role: client cons send from their own socket to their server;
       * server cons send from that server's socket back to the client.
       * con->peer_addr is the address QUIC recorded for this connection. */
      int fd = is_client ? p->cli_fd : p->srv->fd;
      sendto(fd, param.P_EVT_TX.buf, param.P_EVT_TX.len, 0,
             (const struct sockaddr *)con->peer_addr.addr, con->peer_addr.len);
      break;
    }

    case YAWT_Q_EVT_CONNECTED:
      if (is_client) {
        p->connected = 1;
        p->cli_at_conn = _counters(con);
      } else {
        p->srv_con = con;
        p->srv_connected = 1;
        p->srv_at_conn = _counters(con);
      }
      break;

    case YAWT_Q_EVT_STREAM:
      /* EVT_STREAM is documented as gap-free delivery (impl/quic_types.h), so each
       * frame must begin exactly where the last one ended. A doubled offset on the
       * wire shows up here as a frame that is buffered forever instead: delivered
       * stops growing while rx_highest runs ahead of it. */
      if (!is_client) break;
      if (param.P_EVT_STREAM.frame->offset != p->out.delivered) p->out.offset_discontiguous++;
      p->out.delivered += param.P_EVT_STREAM.frame->data_len;
      p->rx_stream_id = param.P_EVT_STREAM.frame->stream_id;
      break;

    case YAWT_Q_EVT_FLOW_CONTROL: {
      const YAWT_Q_FlowControlInfo_t *info = param.P_EVT_FLOW_CONTROL.info;
      if (is_client) {
        /* Keep the first RX event: an honest sender that hits the window will
         * also make us process its DATA_BLOCKED / STREAM_DATA_BLOCKED later,
         * and that handler fires its own RX event. The first one is the
         * threshold raise. */
        if (p->out.fc_events++ == 0) {
          p->out.fc_type = (int)info->type;
          p->out.fc_current_limit = info->current_limit;
          p->out.fc_consumed = info->consumed;
        }
      } else {
        /* The server is the sender: these are the TX threshold alerts. */
        if (info->type != YAWT_Q_FC_STREAM_TX && info->type != YAWT_Q_FC_CONN_TX) break;
        if (p->out.tx_fc_events++ == 0) {
          p->out.tx_fc_type = (int)info->type;
          p->out.tx_fc_current_limit = info->current_limit;
          p->out.tx_fc_consumed = info->consumed;
        }
        p->out.tx_fc_last_type = (int)info->type;
        p->out.tx_fc_last_current_limit = info->current_limit;
        p->out.tx_fc_last_consumed = info->consumed;
      }
      break;
    }

    case YAWT_Q_EVT_CLOSE:
      /* con is being torn down; nothing may dereference it afterwards. */
      if (con == p->con) p->con = NULL;
      if (con == p->srv_con) p->srv_con = NULL;
      break;

    default:
      break;
  }
}

/* ------------------------------------------------------------------ */
/* The pump: service every socket, then run maintenance for all cons   */
/* ------------------------------------------------------------------ */

static void _pump(double deadline, int (*pred)(void)) {
  while (_now() < deadline) {
    struct pollfd fds[MAX_PAIRS + MAX_PAIRS];
    int n = 0;
    for (int i = 0; i < g_nsrv; i++) {
      fds[n].fd = g_srvs[i].fd; fds[n].events = POLLIN; fds[n].revents = 0; n++;
    }
    for (int i = 0; i < g_npairs; i++) {
      fds[n].fd = g_pairs[i].cli_fd; fds[n].events = POLLIN; fds[n].revents = 0; n++;
    }
    if (poll(fds, (nfds_t)n, 5) > 0) {
      uint8_t buf[2048];
      for (int k = 0; k < n; k++) {
        if (!(fds[k].revents & POLLIN)) continue;
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t r = recvfrom(fds[k].fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
        if (r <= 0) continue;
        YAWT_Q_PeerAddr_t addr = { .addr = &from, .len = fl };
        if (k < g_nsrv) {
          Srv_t *s = &g_srvs[k];
          YAWT_q_con_rx(&s->ep, buf, (size_t)r, &addr, _now());
        } else {
          Pair_t *p = &g_pairs[k - g_nsrv];
          YAWT_q_con_rx(&p->ep, buf, (size_t)r, &addr, _now());
        }
      }
    }
    YAWT_q_con_maintain(_now());
    if (pred && pred()) return;
  }
}

static int _pred_all_connected(void) {
  for (int i = 0; i < g_npairs; i++) {
    if (!g_pairs[i].connected || !g_pairs[i].srv_connected) return 0;
  }
  return 1;
}

/* Decided means every receiver closed on the overshoot, or everything it was
 * ever going to deliver has arrived. */
static int _pred_decided(void) {
  for (int i = 0; i < g_npairs; i++) {
    Pair_t *p = &g_pairs[i];
    if (!p->con) continue;
    if (p->con->state & (YAWT_Q_STATE_SELF_CLOSE_CLOSING |
                         YAWT_Q_STATE_PEER_CLOSE_DRAINING)) continue;
    if (p->out.delivered >= p->expect_bytes) continue;
    return 0;
  }
  return 1;
}

/* ------------------------------------------------------------------ */
/* Case scaffolding                                                    */
/* ------------------------------------------------------------------ */

static void _case_begin(const char *label) {
  g_cases++;
  g_case = label;
  g_npairs = 0;
  g_nsrv = 0;
  memset(g_pairs, 0, sizeof(g_pairs));
  memset(g_srvs, 0, sizeof(g_srvs));
  memset(g_payload, 0x5a, sizeof(g_payload));
}

/* Add a server endpoint: socket, credentials, and endpoint config. Returns NULL
 * on failure (already reported). */
static Srv_t *_srv_add(void) {
  if (g_nsrv >= MAX_PAIRS) { _report("too many servers"); return NULL; }
  Srv_t *s = &g_srvs[g_nsrv++];
  s->fd = _open_socket(&s->sa);
  if (s->fd < 0) { _report("could not bind server socket: %s", strerror(errno)); return NULL; }
  s->cred = YAWT_q_crypto_cred_new(g_cert, g_key, g_cert);
  if (!s->cred) { _report("server credentials failed"); return NULL; }
  s->ep = (YAWT_Q_Endpoint_t){
    .role = YAWT_Q_ROLE_SERVER,
    .cred = s->cred,
    .user_data = s,
  };
  return s;
}

/* Add a client receiver advertising conn_limit/stream_limit, talking to server
 * endpoint srv; the paired server connection will write expect_bytes once the
 * handshake is up. */
static void _pair_add(Srv_t *srv, uint64_t conn_limit, uint64_t stream_limit,
                      uint64_t expect_bytes, int split_writes) {
  if (g_npairs >= MAX_PAIRS) { _report("too many pairs"); return; }
  Pair_t *p = &g_pairs[g_npairs++];
  p->srv = srv;
  p->expect_bytes = expect_bytes;
  p->split_writes = split_writes;
  p->override_limits = 1;

  p->cli_fd = _open_socket(&p->cli_sa);
  if (p->cli_fd < 0) { _report("could not bind client socket: %s", strerror(errno)); return; }
  p->cred = YAWT_q_crypto_cred_new(NULL, NULL, g_cert);   /* trust only the test cert */
  if (!p->cred) { _report("client credentials failed"); return; }

  YAWT_Q_FlowControl_t fc = *YAWT_q_security_get_default_fc();
  fc.max_data = conn_limit;
  fc.max_stream_data_bidi_remote = stream_limit;

  p->ep = (YAWT_Q_Endpoint_t){
    .role = YAWT_Q_ROLE_CLIENT,
    .cred = p->cred,
    .user_data = p,
  };

  YAWT_Q_Con_Create_Info_t info;
  memset(&info, 0, sizeof(info));
  info.peer_addr.addr = &srv->sa;
  info.peer_addr.len = sizeof(srv->sa);
  info.hostname = "localhost";
  info.local_fc = &fc;

  if (YAWT_q_con_connect(&p->ep, &info, _now()) != YAWT_Q_OK) {
    _report("YAWT_q_con_connect failed");
    return;
  }
}

/* The receiver advertised tight limits in its transport parameters. Overstate
 * them so the sender's own §4.1 send gate cannot stop it: a receiver has to
 * survive a peer that ignores what it was told. */
static void _server_send(Pair_t *p) {
  YAWT_Q_Context_t *srv = p->srv_con;
  if (!srv) { _report("no server connection for this client"); return; }
  if (p->override_limits) {
    srv->peer_fc.max_data = BIG;
    srv->peer_fc.max_stream_data_bidi_local = BIG;
    srv->peer_fc.max_stream_data_bidi_remote = BIG;
  }

  uint64_t sid = YAWT_q_con_next_stream_id(srv, true);
  p->srv_stream_id = sid;
  uint64_t send_bytes = p->expect_bytes;

  /* The #12 cases split the write into one sub-chunk per call on purpose: a single
   * call bigger than YAWT_Q_STREAM_CHUNK_MAX hits #38 (every frame after the first
   * carries twice its intended offset), and that would answer a reassembly question
   * instead of the §4.1 ordering question these cases exist for. The #38 case asks
   * for the split to be off, and must not need it once the bug is fixed. */
  if (!p->split_writes) {
    YAWT_Q_IoVec_t iov;
    iov.buf = g_payload;
    iov.len = (size_t)send_bytes;
    if (YAWT_q_con_send_stream(srv, sid, &iov, 1, 0) != YAWT_Q_OK)
      _report("send_stream rejected the write");
  } else {
    uint64_t off = 0;
    while (off < send_bytes) {
      uint64_t n = send_bytes - off;
      if (n > CHUNK) n = CHUNK;
      YAWT_Q_IoVec_t iov;
      iov.buf = g_payload + off;
      iov.len = (size_t)n;
      if (YAWT_q_con_send_stream(srv, sid, &iov, 1, 0) != YAWT_Q_OK)
        _report("send_stream rejected the write");
      off += n;
    }
  }
}

static void _snapshot(const Pair_t *p, Outcome_t *out) {
  memset(out, 0, sizeof(*out));
  out->delivered = p->out.delivered;
  out->offset_discontiguous = p->out.offset_discontiguous;
  out->fc_events = p->out.fc_events;
  out->fc_type = p->out.fc_type;
  out->fc_current_limit = p->out.fc_current_limit;
  out->fc_consumed = p->out.fc_consumed;
  out->tx_fc_events = p->out.tx_fc_events;
  out->tx_fc_type = p->out.tx_fc_type;
  out->tx_fc_current_limit = p->out.tx_fc_current_limit;
  out->tx_fc_consumed = p->out.tx_fc_consumed;
  out->tx_fc_last_type = p->out.tx_fc_last_type;
  out->tx_fc_last_current_limit = p->out.tx_fc_last_current_limit;
  out->tx_fc_last_consumed = p->out.tx_fc_last_consumed;
  if (!p->con) return;
  out->closing = (p->con->state & YAWT_Q_STATE_SELF_CLOSE_CLOSING) != 0;
  out->close_code = p->con->close_code;
  out->conn_limit = p->con->local_fc.max_data;

  YAWT_Q_StreamUserData_t *sud = YAWT_q_con_get_stream_userdata(p->con, p->rx_stream_id);
  if (sud) {
    YAWT_Q_Stream_t *m = (YAWT_Q_Stream_t *)sud->user_data[YAWT_UD_QUIC];
    if (m) {
      out->stream_limit = m->fc.rx_max_data;
      out->rx_next = m->rx_next_offset;
      out->rx_highest = m->rx_highest_offset;
    }
  }
}

static void _case_end(void) {
  for (int i = 0; i < g_npairs; i++) {
    Pair_t *p = &g_pairs[i];
    if (p->con) YAWT_q_con_free(&p->con);
    if (p->srv_con) YAWT_q_con_free(&p->srv_con);
    if (p->cred) YAWT_q_crypto_cred_free(&p->cred);
    if (p->cli_fd >= 0) close(p->cli_fd);
  }
  for (int i = 0; i < g_nsrv; i++) {
    Srv_t *s = &g_srvs[i];
    if (s->cred) YAWT_q_crypto_cred_free(&s->cred);
    if (s->fd >= 0) close(s->fd);
  }
  g_npairs = 0;
  g_nsrv = 0;
}

/* ------------------------------------------------------------------ */
/* The #12 / #38 cases                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
  uint64_t conn_limit;
  uint64_t stream_limit;
  uint64_t peer_send;
  int expect_close;
  int expect_fc_event;
  int split_writes;
  int override_limits;
  YAWT_Q_FlowControlType_t expect_fc_type;
  uint64_t expect_fc_consumed;   /* 0 => expect_fc_consumed falls back to peer_send */
  /* Sender-side TX alerts. 0 events means the sender must stay quiet. */
  int expect_tx_events;
  YAWT_Q_FlowControlType_t expect_tx_type;
  uint64_t expect_tx_first_limit;
  uint64_t expect_tx_first_consumed;
  uint64_t expect_tx_last_limit;
  uint64_t expect_tx_last_consumed;
  int skip_rx_checks;            /* TX-only case: the RX window may grow more than once */
} CaseCfg_t;

/* One end-to-end scenario: the client advertises conn_limit and stream_limit, the
 * server then writes peer_send bytes, and the caller says what the client must do
 * about it. expect_fc_event is the honest-peer half of the same ordering: crossing
 * 75% has to warn and grow even when enforcing comes first. split_writes controls
 * the sender: 1 issues one con_send_stream per CHUNK (the #12 cases, which need the
 * frames to be addressed correctly to be about flow control at all), 0 issues the
 * whole write in one call and lets the library chunk it, which is #38's subject.
 * override_limits=1 makes the sender lie about the peer's window so the receiver's
 * enforcement is what is under test; 0 leaves the honest sender gated by the peer.
 * expect_tx_* checks the sender-side informational alerts; skip_rx_checks leaves
 * those out when the receiver's window grows more than once. */
static void _run_case(const char *label, CaseCfg_t cfg) {
  int failures_before = g_failures;
  _case_begin(label);
  Srv_t *srv = _srv_add();
  if (!srv) { _case_end(); return; }

  YAWT_q_con_set_event_handler(_on_event);
  _pair_add(srv, cfg.conn_limit, cfg.stream_limit, cfg.peer_send, cfg.split_writes);
  Pair_t *p = &g_pairs[0];
  if (!p->con) { _case_end(); return; }
  p->override_limits = cfg.override_limits;

  double t0 = _now();
  _pump(t0 + 5.0, _pred_all_connected);
  if (!_pred_all_connected()) { _report("handshake did not complete"); _case_end(); return; }

  _server_send(p);
  _pump(t0 + 5.0, _pred_decided);

  Outcome_t snap;
  _snapshot(p, &snap);

  /* Keep the sockets turning so a queued CONNECTION_CLOSE actually reaches the peer. */
  _pump(_now() + 0.5, NULL);

  if (cfg.expect_close) {
    _expect(snap.closing,
            "peer wrote %llu bytes past the advertised limit and was forgiven "
            "(stream limit %llu, connection limit %llu, delivered %llu)",
            (unsigned long long)cfg.peer_send, (unsigned long long)snap.stream_limit,
            (unsigned long long)snap.conn_limit, (unsigned long long)snap.delivered);
    _expect(snap.close_code == YAWT_Q_ERR_FLOW_CONTROL_ERROR,
            "close code is 0x%llx, expected FLOW_CONTROL_ERROR (0x%llx)",
            (unsigned long long)snap.close_code,
            (unsigned long long)YAWT_Q_ERR_FLOW_CONTROL_ERROR);
    _expect(snap.stream_limit == cfg.stream_limit,
            "stream limit was raised to %llu instead of being enforced at %llu",
            (unsigned long long)snap.stream_limit, (unsigned long long)cfg.stream_limit);
    _expect(snap.conn_limit == cfg.conn_limit,
            "connection limit was raised to %llu instead of being enforced at %llu",
            (unsigned long long)snap.conn_limit, (unsigned long long)cfg.conn_limit);
    _expect(snap.fc_events == 0,
            "the frame that broke the limit also fired %d flow-control event(s)",
            snap.fc_events);
  } else {
    _expect(!snap.closing, "an honest peer was closed with code 0x%llx",
            (unsigned long long)snap.close_code);
    _expect(snap.delivered == cfg.peer_send, "delivered %llu of %llu bytes",
            (unsigned long long)snap.delivered, (unsigned long long)cfg.peer_send);

    /* Offset integrity, the #38 invariant. Both hold for every honest peer: the
     * highest offset the wire claimed is the size of the write (a doubled offset
     * pushes it past the end and strands the tail as a gap), and nothing was
     * delivered out of order. */
    _expect(snap.rx_highest == cfg.peer_send,
            "peer frames reached offset %llu for a %llu byte write: offsets doubled on the wire (#38)",
            (unsigned long long)snap.rx_highest, (unsigned long long)cfg.peer_send);
    _expect(snap.rx_next == cfg.peer_send, "reassembly stopped at %llu of %llu bytes",
            (unsigned long long)snap.rx_next, (unsigned long long)cfg.peer_send);
    _expect(snap.offset_discontiguous == 0,
            "%d delivered frame(s) did not start where the previous one ended",
            snap.offset_discontiguous);

    if (!cfg.skip_rx_checks) {
      if (cfg.expect_fc_event) {
        uint64_t limit = cfg.expect_fc_type == YAWT_Q_FC_CONN_RX
                       ? cfg.conn_limit : cfg.stream_limit;
        uint64_t consumed = cfg.expect_fc_consumed
                          ? cfg.expect_fc_consumed : cfg.peer_send;
        _expect(snap.fc_events >= 1, "crossing the 75%% threshold fired no flow-control event");
        _expect(snap.fc_type == (int)cfg.expect_fc_type,
                "flow-control event type %d, expected %d", snap.fc_type,
                (int)cfg.expect_fc_type);
        _expect(snap.fc_current_limit == limit,
                "event reported current_limit %llu, expected the pre-raise %llu",
                (unsigned long long)snap.fc_current_limit, (unsigned long long)limit);
        _expect(snap.fc_consumed == consumed, "event reported consumed %llu, expected %llu",
                (unsigned long long)snap.fc_consumed, (unsigned long long)consumed);
        if (cfg.expect_fc_type == YAWT_Q_FC_CONN_RX) {
          _expect(snap.conn_limit == cfg.conn_limit * 2,
                  "connection window was not grown for an honest peer: max_data %llu, expected %llu",
                  (unsigned long long)snap.conn_limit,
                  (unsigned long long)(cfg.conn_limit * 2));
        } else {
          _expect(snap.stream_limit == cfg.stream_limit * 2,
                  "window was not grown for an honest peer: rx_max_data %llu, expected %llu",
                  (unsigned long long)snap.stream_limit,
                  (unsigned long long)(cfg.stream_limit * 2));
        }
      } else {
        _expect(snap.stream_limit == cfg.stream_limit,
                "stream limit moved to %llu without the threshold being crossed",
                (unsigned long long)snap.stream_limit);
        _expect(snap.fc_events == 0, "flow-control fired %d event(s) below the threshold",
                snap.fc_events);
      }
    }

    if (cfg.expect_tx_events) {
      _expect(snap.tx_fc_events == cfg.expect_tx_events,
              "sender fired %d TX flow-control event(s), expected %d",
              snap.tx_fc_events, cfg.expect_tx_events);
      _expect(snap.tx_fc_type == (int)cfg.expect_tx_type,
              "first TX event type %d, expected %d",
              snap.tx_fc_type, (int)cfg.expect_tx_type);
      _expect(snap.tx_fc_current_limit == cfg.expect_tx_first_limit,
              "first TX event limit %llu, expected %llu",
              (unsigned long long)snap.tx_fc_current_limit,
              (unsigned long long)cfg.expect_tx_first_limit);
      _expect(snap.tx_fc_consumed == cfg.expect_tx_first_consumed,
              "first TX event consumed %llu, expected %llu",
              (unsigned long long)snap.tx_fc_consumed,
              (unsigned long long)cfg.expect_tx_first_consumed);
      _expect(snap.tx_fc_last_type == (int)cfg.expect_tx_type,
              "last TX event type %d, expected %d",
              snap.tx_fc_last_type, (int)cfg.expect_tx_type);
      _expect(snap.tx_fc_last_current_limit == cfg.expect_tx_last_limit,
              "last TX event limit %llu, expected %llu",
              (unsigned long long)snap.tx_fc_last_current_limit,
              (unsigned long long)cfg.expect_tx_last_limit);
      _expect(snap.tx_fc_last_consumed == cfg.expect_tx_last_consumed,
              "last TX event consumed %llu, expected %llu",
              (unsigned long long)snap.tx_fc_last_consumed,
              (unsigned long long)cfg.expect_tx_last_consumed);
    } else {
      _expect(snap.tx_fc_events == 0,
              "sender fired %d TX flow-control event(s) without a crossing",
              snap.tx_fc_events);
    }
  }

  _case_end();
  if (g_failures == failures_before) printf("PASS [%s]\n", label);
}

/* ------------------------------------------------------------------ */
/* #11: a lost packet must not grow the window                         */
/* ------------------------------------------------------------------ */

/* True once the tail of a gapped write is sitting in the reorder buffer. */
static int _pred_gap_buffered(void) {
  return g_pairs[0].con && ANB_slab_item_count(g_pairs[0].con->stream_rx) > 0;
}

/* The server's first bidi stream. Nothing has been delivered yet in the gap
 * phase, so the event path has not recorded a stream id to look up. */
static YAWT_Q_Stream_t *_server_stream(const Pair_t *p) {
  if (!p->con) return NULL;
  YAWT_Q_StreamUserData_t *sud = YAWT_q_con_get_stream_userdata(p->con, YAWT_Q_S_BIDI);
  if (!sud) return NULL;
  return (YAWT_Q_Stream_t *)sud->user_data[YAWT_UD_QUIC];
}

/* Drop the first data packet. The 316-byte tail arrives at offset 1284 and
 * is buffered; delivered stays 0, so the limit must not move. The
 * retransmission (~0.5s) fills the gap, and only then may the window grow. */
static void _run_loss_case(void) {
  const char *label = "lost packet does not grow the window";
  int failures_before = g_failures;
  _case_begin(label);
  Srv_t *srv = _srv_add();
  if (!srv) { _case_end(); return; }

  YAWT_q_con_set_event_handler(_on_event);
  _pair_add(srv, BIG, FC_LIMIT, NEAR, 1);
  Pair_t *p = &g_pairs[0];
  if (!p->con) { _case_end(); return; }

  double t0 = _now();
  _pump(t0 + 5.0, _pred_all_connected);
  if (!_pred_all_connected()) { _report("handshake did not complete"); _case_end(); return; }

  p->drop_large_tx = 1;
  _server_send(p);

  /* Stay inside the retransmit timer so the observation is of the gap, not
   * of the recovery. */
  double rto = YAWT_q_con_get_maint_config()->retransmit_initial;
  _pump(_now() + rto * 0.6, _pred_gap_buffered);

  YAWT_Q_Stream_t *m = _server_stream(p);
  _expect(p->con && !(p->con->state & YAWT_Q_STATE_SELF_CLOSE_CLOSING),
          "receiver closed during the gap (code 0x%llx)",
          p->con ? (unsigned long long)p->con->close_code : 0);
  _expect(m != NULL, "tail frame never arrived: nothing was buffered");
  if (m) {
    _expect(p->out.delivered == 0, "delivered %llu during the gap; the drop missed the first packet",
            (unsigned long long)p->out.delivered);
    _expect(m->rx_next_offset == 0, "reassembly advanced to %llu during the gap",
            (unsigned long long)m->rx_next_offset);
    _expect(m->rx_highest_offset == NEAR,
            "highest offset is %llu, expected %llu: the tail did not extend the meter",
            (unsigned long long)m->rx_highest_offset, (unsigned long long)NEAR);
    _expect(m->fc.rx_max_data == FC_LIMIT,
            "window grew to %llu from buffered data (highest %llu, delivered 0)",
            (unsigned long long)m->fc.rx_max_data, (unsigned long long)m->rx_highest_offset);
    _expect(ANB_slab_item_count(p->con->stream_rx) == 1,
            "reorder buffer holds %zu frames, expected the one tail frame",
            ANB_slab_item_count(p->con->stream_rx));
    _expect(p->out.fc_events == 0, "flow-control fired %d event(s) for data that was only buffered",
            p->out.fc_events);
  }

  /* Let the retransmission through and wait for it to be delivered. */
  p->drop_large_tx = 0;
  _pump(_now() + rto + 1.5, _pred_decided);

  Outcome_t snap;
  _snapshot(p, &snap);
  _expect(!snap.closing, "receiver closed once the gap was filled (code 0x%llx)",
          (unsigned long long)snap.close_code);
  _expect(snap.delivered == NEAR, "delivered %llu of %llu after retransmission",
          (unsigned long long)snap.delivered, (unsigned long long)NEAR);
  _expect(p->con && ANB_slab_size(p->con->stream_rx) == 0,
          "reorder buffer still holds %zu bytes after the gap was filled",
          p->con ? ANB_slab_size(p->con->stream_rx) : 0);
  _expect(snap.stream_limit == FC_LIMIT * 2,
          "window is %llu after delivery, expected %llu",
          (unsigned long long)snap.stream_limit, (unsigned long long)(FC_LIMIT * 2));
  _expect(snap.fc_events >= 1, "delivery past the threshold fired no flow-control event");
  _expect(snap.conn_limit == BIG, "connection limit moved to %llu; growth is per delivered byte, and %llu is under the threshold",
          (unsigned long long)snap.conn_limit, (unsigned long long)NEAR);

  _pump(_now() + 0.3, NULL);
  _case_end();
  if (g_failures == failures_before) printf("PASS [%s]\n", label);
}

/* ------------------------------------------------------------------ */
/* Coexistence regression: two clients, one server, one process        */
/* ------------------------------------------------------------------ */

/* Two clients talking to one server in a single process. Every connection is
 * indexed only by its locally minted CID and dispatched only on an endpoint of
 * matching role; both handshakes and deliveries must complete cleanly. */
static void _expect_full_delivery(const Pair_t *p, char tag) {
  Outcome_t snap;
  _snapshot(p, &snap);
  _expect(!snap.closing, "client %c was closed with code 0x%llx",
          tag, (unsigned long long)snap.close_code);
  _expect(snap.delivered == MULTIFRAME, "client %c delivered %llu of %llu bytes",
          tag, (unsigned long long)snap.delivered, (unsigned long long)MULTIFRAME);
  _expect(snap.rx_highest == MULTIFRAME,
          "client %c frames reached offset %llu for a %llu byte write",
          tag, (unsigned long long)snap.rx_highest, (unsigned long long)MULTIFRAME);
  _expect(snap.rx_next == MULTIFRAME, "client %c reassembly stopped at %llu of %llu bytes",
          tag, (unsigned long long)snap.rx_next, (unsigned long long)MULTIFRAME);
  _expect(snap.offset_discontiguous == 0,
          "client %c: %d delivered frame(s) did not start where the previous one ended",
          tag, snap.offset_discontiguous);
}

static void _run_two_clients_case(void) {
  const char *label = "two clients, one server, one process";
  int failures_before = g_failures;
  _case_begin(label);
  Srv_t *srv = _srv_add();
  if (!srv) { _case_end(); return; }

  YAWT_q_con_set_event_handler(_on_event);
  _pair_add(srv, BIG, BIG, MULTIFRAME, 0);
  _pair_add(srv, BIG, BIG, MULTIFRAME, 0);
  if (!g_pairs[0].con || !g_pairs[1].con) { _case_end(); return; }

  double t0 = _now();
  _pump(t0 + 5.0, _pred_all_connected);
  if (!_pred_all_connected()) {
    _report("handshakes did not complete: client odcid entries shadowed the server "
            "(connected: A=%d/%d B=%d/%d)",
            g_pairs[0].connected, g_pairs[0].srv_connected,
            g_pairs[1].connected, g_pairs[1].srv_connected);
    _case_end();
    return;
  }

  _expect(g_pairs[0].srv_con != g_pairs[1].srv_con,
          "both clients were served by the same server connection");

  _server_send(&g_pairs[0]);
  _server_send(&g_pairs[1]);
  _pump(t0 + 5.0, _pred_decided);

  _expect_full_delivery(&g_pairs[0], 'A');
  _expect_full_delivery(&g_pairs[1], 'B');

  _pump(_now() + 0.3, NULL);
  _case_end();
  if (g_failures == failures_before) printf("PASS [%s]\n", label);
}

/* Two server endpoints in one process, each on its own UDP socket. Every
 * connection is indexed solely by its locally minted 20-byte CID, and
 * stateless Retry replies route back to the receiving socket via
 * endpoint_user_data. */
static void _run_two_servers_case(void) {
  const char *label = "two servers, one process";
  int failures_before = g_failures;
  _case_begin(label);
  Srv_t *srv_a = _srv_add();
  Srv_t *srv_b = _srv_add();
  if (!srv_a || !srv_b) { _case_end(); return; }

  YAWT_q_con_set_event_handler(_on_event);
  _pair_add(srv_a, BIG, BIG, MULTIFRAME, 0);
  _pair_add(srv_b, BIG, BIG, MULTIFRAME, 0);
  if (!g_pairs[0].con || !g_pairs[1].con) { _case_end(); return; }

  double t0 = _now();
  _pump(t0 + 5.0, _pred_all_connected);
  if (!_pred_all_connected()) {
    _report("handshakes did not complete across two servers "
            "(connected: A=%d/%d B=%d/%d)",
            g_pairs[0].connected, g_pairs[0].srv_connected,
            g_pairs[1].connected, g_pairs[1].srv_connected);
    _case_end();
    return;
  }

  _expect(g_pairs[0].srv_con != g_pairs[1].srv_con,
          "both servers share one server connection");

  _server_send(&g_pairs[0]);
  _server_send(&g_pairs[1]);
  _pump(t0 + 5.0, _pred_decided);

  _expect_full_delivery(&g_pairs[0], 'A');
  _expect_full_delivery(&g_pairs[1], 'B');

  _pump(_now() + 0.3, NULL);
  _case_end();
  if (g_failures == failures_before) printf("PASS [%s]\n", label);
}

/* ------------------------------------------------------------------ */
/* fc meter regression (#4/#11): fc_* counts stream bytes and never resets */
/* ------------------------------------------------------------------ */

/* The shared tx_count_bytes/rx_count_bytes fields counted wire bytes while
 * pre-validation, stream bytes after, and were zeroed at the validation seam.
 * Deleting the reset closes the erasure race: a stream frame that overtakes
 * the local handshake-completion signal — UDP reordering today, 0-RTT if it
 * is ever implemented — keeps counting.
 *
 * The reordering itself cannot be produced by an in-order loopback socket, so
 * the case stands in for it by pre-loading the client's fc_rx_bytes before
 * the handshake finishes: the old code zeroed exactly that field moments
 * before EVT_CONNECTED fired, so the seam assertion is what a reset reintroduction
 * would trip. The rest pins the unit purity on the honest path. */
static void _run_counter_case(void) {
  const char *label = "fc meter purity";
  int failures_before = g_failures;
  _case_begin(label);
  Srv_t *srv = _srv_add();
  if (!srv) { _case_end(); return; }

  const uint64_t POKED = 12345;   /* < BIG: neither enforcement nor threshold reacts */

  YAWT_q_con_set_event_handler(_on_event);
  _pair_add(srv, BIG, BIG, MULTIFRAME, 0);
  Pair_t *p = &g_pairs[0];
  if (!p->con) { _case_end(); return; }
  p->con->stats.fc_rx_bytes = POKED;

  double t0 = _now();
  _pump(t0 + 5.0, _pred_all_connected);
  if (!_pred_all_connected()) { _report("handshake did not complete"); _case_end(); return; }

  /* The seam: bytes counted before validation survive it (the erasure fix). */
  _expect(p->cli_at_conn.fc_rx == POKED,
          "fc_rx_bytes was %llu at EVT_CONNECTED, expected poked %llu: the reset is back",
          (unsigned long long)p->cli_at_conn.fc_rx, (unsigned long long)POKED);
  _expect(p->srv_at_conn.fc_rx == 0,
          "server fc_rx is %llu before any stream data: wire bytes are polluting it",
          (unsigned long long)p->srv_at_conn.fc_rx);
  _expect(p->cli_at_conn.fc_tx == 0,
          "client fc_tx is %llu, expected 0: its pre-validation handshake wire bytes are "
          "flow-control-polluting again",
          (unsigned long long)p->cli_at_conn.fc_tx);

  _server_send(p);

  /* Accounting belongs to drain, not enqueue: the write has assigned offsets
   * but must not consume flow-control credit until a packet carries it. */
  YAWT_Q_StreamUserData_t *ssud =
      YAWT_q_con_get_stream_userdata(p->srv_con, p->srv_stream_id);
  YAWT_Q_Stream_t *sm = ssud
      ? (YAWT_Q_Stream_t *)ssud->user_data[YAWT_UD_QUIC] : NULL;
  _expect(sm && sm->tx_next_offset == MULTIFRAME,
          "server tx_next_offset is %llu after queueing %llu bytes",
          (unsigned long long)(sm ? sm->tx_next_offset : 0),
          (unsigned long long)MULTIFRAME);
  _expect(sm && sm->tx_sent_offset == 0,
          "server tx_sent_offset is %llu before drain, expected 0",
          (unsigned long long)(sm ? sm->tx_sent_offset : 0));
  _expect(p->srv_con->stats.fc_tx_bytes == 0,
          "server fc_tx_bytes is %llu immediately after send_stream, expected 0: "
          "accounting is still at enqueue",
          (unsigned long long)p->srv_con->stats.fc_tx_bytes);

  _pump(t0 + 5.0, _pred_decided);

  /* Steady state: fc is stream body bytes exactly, on both sides of the
   * metering (rx by largest offset, tx by sent offset), and includes
   * the pre-seam stand-in. delivered == fc_rx - POKED ties it to the wire. */
  _expect(p->out.delivered == MULTIFRAME, "delivered %llu of %llu bytes",
          (unsigned long long)p->out.delivered, (unsigned long long)MULTIFRAME);
  _expect(p->con->stats.fc_rx_bytes == POKED + MULTIFRAME,
          "client fc_rx_bytes is %llu, expected %llu (poked + stream bytes, never reset)",
          (unsigned long long)p->con->stats.fc_rx_bytes,
          (unsigned long long)(POKED + MULTIFRAME));
  _expect(p->srv_con->stats.fc_tx_bytes == MULTIFRAME,
          "server fc_tx_bytes is %llu, expected %llu (sent payload, not wire size)",
          (unsigned long long)p->srv_con->stats.fc_tx_bytes,
          (unsigned long long)MULTIFRAME);
  _expect(sm && sm->tx_sent_offset == MULTIFRAME,
          "server tx_sent_offset is %llu after drain, expected %llu",
          (unsigned long long)(sm ? sm->tx_sent_offset : 0),
          (unsigned long long)MULTIFRAME);
  _expect(p->con->stats.fc_tx_bytes == 0,
          "client fc_tx_bytes is %llu, expected 0: the client queued no stream data",
          (unsigned long long)p->con->stats.fc_tx_bytes);
  _expect(p->srv_con->stats.fc_rx_bytes == 0,
          "server fc_rx_bytes is %llu, expected 0: CRYPTO handshake bytes must not count",
          (unsigned long long)p->srv_con->stats.fc_rx_bytes);

  Counters_t cli_now = _counters(p->con), srv_now = _counters(p->srv_con);

  /* fc monotonic across and past the seam — nothing decreases, ever. */
  _expect(cli_now.fc_rx >= p->cli_at_conn.fc_rx, "client fc_rx went backwards");
  _expect(srv_now.fc_tx >= p->srv_at_conn.fc_tx, "server fc_tx went backwards");

  _pump(_now() + 0.3, NULL);
  _case_end();
  if (g_failures == failures_before) printf("PASS [%s]\n", label);
}

/* ------------------------------------------------------------------ */
/* Scaffolding                                                         */
/* ------------------------------------------------------------------ */

static int _open_socket(struct sockaddr_in *sa) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  memset(sa, 0, sizeof(*sa));
  sa->sin_family = AF_INET;
  sa->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sa->sin_port = 0;
  if (bind(fd, (const struct sockaddr *)sa, sizeof(*sa)) != 0) { close(fd); return -1; }
  socklen_t l = sizeof(*sa);
  if (getsockname(fd, (struct sockaddr *)sa, &l) != 0) { close(fd); return -1; }
  return fd;
}

static void _cleanup(void) {
  if (!g_tmpdir[0]) return;
  unlink(g_cert);
  unlink(g_key);
  rmdir(g_tmpdir);
  g_tmpdir[0] = '\0';
}

/* Same approach as tests/integration/test_h3_client.py: generate a fresh
 * self-signed CN=localhost cert. The client verifies the chain
 * (YAWT_q_crypto_set_hostname -> gnutls_session_set_verify_cert), and a
 * checked-in cert would eventually expire. */
static int _make_cert(void) {
  strcpy(g_tmpdir, "/tmp/yawt_fc_XXXXXX");
  if (!mkdtemp(g_tmpdir)) { fprintf(stderr, "mkdtemp: %s\n", strerror(errno)); return 0; }
  snprintf(g_cert, sizeof(g_cert), "%s/cert.pem", g_tmpdir);
  snprintf(g_key, sizeof(g_key), "%s/key.pem", g_tmpdir);

  char cmd[512];
  snprintf(cmd, sizeof(cmd),
           "openssl req -x509 -newkey rsa:2048 -keyout '%s' -out '%s' "
           "-days 1 -nodes -subj '/CN=localhost' >/dev/null 2>&1", g_key, g_cert);
  if (system(cmd) != 0) { fprintf(stderr, "openssl req failed (is openssl installed?)\n"); return 0; }
  atexit(_cleanup);
  return 1;
}

int main(void) {
  YAWT_Q_SecurityPolicy_t pol = *YAWT_q_security_get();
  pol.fc_threshold_percent = 75;
  pol.fc_auto_increase_factor = 2;
  YAWT_q_security_set(&pol);

  if (!_make_cert()) return 77;
  gnutls_global_init();

  /* #12: a frame that breaks the limit has to be caught before the auto-raise
   * can forgive it, at both levels of §4.1. */
  _run_case("stream limit overshoot", (CaseCfg_t){
      .conn_limit = BIG, .stream_limit = FC_LIMIT, .peer_send = OVERSHOOT,
      .expect_close = 1, .split_writes = 1, .override_limits = 1 });
  _run_case("connection limit overshoot", (CaseCfg_t){
      .conn_limit = FC_LIMIT, .stream_limit = BIG, .peer_send = OVERSHOOT,
      .expect_close = 1, .split_writes = 1, .override_limits = 1 });

  /* And enforcing first must cost an honest peer nothing. */
  _run_case("threshold warns and grows", (CaseCfg_t){
      .conn_limit = BIG, .stream_limit = FC_LIMIT, .peer_send = NEAR,
      .expect_fc_event = 1, .split_writes = 1, .override_limits = 1,
      .expect_fc_type = YAWT_Q_FC_STREAM_RX });
  _run_case("exactly at the limit is legal", (CaseCfg_t){
      .conn_limit = BIG, .stream_limit = FC_LIMIT, .peer_send = EXACT,
      .expect_fc_event = 1, .split_writes = 1, .override_limits = 1,
      .expect_fc_type = YAWT_Q_FC_STREAM_RX });
  _run_case("below the threshold stays quiet", (CaseCfg_t){
      .conn_limit = BIG, .stream_limit = FC_LIMIT, .peer_send = QUIET,
      .split_writes = 1, .override_limits = 1 });

  /* C_BUGS_ADDRESSED.md #3: an honest sender must send everything that fits and
   * then resume when the receiver's threshold raise arrives. The first two frames
   * end exactly at OVERWINDOW, so this exercises the per-frame gate without
   * depending on partial-frame sends. */
  _run_case("honest stream window does not stall", (CaseCfg_t){
      .conn_limit = BIG, .stream_limit = OVERWINDOW, .peer_send = MULTIFRAME,
      .expect_fc_event = 1, .split_writes = 0, .override_limits = 0,
      .expect_fc_type = YAWT_Q_FC_STREAM_RX, .expect_fc_consumed = OVERWINDOW,
      .expect_tx_events = 1, .expect_tx_type = YAWT_Q_FC_STREAM_TX,
      .expect_tx_first_limit = OVERWINDOW, .expect_tx_first_consumed = OVERWINDOW,
      .expect_tx_last_limit = OVERWINDOW, .expect_tx_last_consumed = OVERWINDOW });
  _run_case("honest connection window does not stall", (CaseCfg_t){
      .conn_limit = OVERWINDOW, .stream_limit = BIG, .peer_send = MULTIFRAME,
      .expect_fc_event = 1, .split_writes = 0, .override_limits = 0,
      .expect_fc_type = YAWT_Q_FC_CONN_RX, .expect_fc_consumed = OVERWINDOW,
      .expect_tx_events = 1, .expect_tx_type = YAWT_Q_FC_CONN_TX,
      .expect_tx_first_limit = OVERWINDOW, .expect_tx_first_consumed = OVERWINDOW,
      .expect_tx_last_limit = OVERWINDOW, .expect_tx_last_consumed = OVERWINDOW });
  _run_case("tx below the threshold stays quiet", (CaseCfg_t){
      .conn_limit = BIG, .stream_limit = FC_LIMIT, .peer_send = QUIET,
      .split_writes = 0, .override_limits = 0 });
  /* The first window fires at 2568. The receiver then advertises 5136, whose
   * 75% line is 3852: the third frame ends exactly there and fires again; the
   * fourth frame ends at 5136 and must not fire a third time. */
  _run_case("tx threshold re-arms after MAX_STREAM_DATA", (CaseCfg_t){
      .conn_limit = BIG, .stream_limit = OVERWINDOW, .peer_send = 4 * CHUNK,
      .split_writes = 0, .override_limits = 0, .skip_rx_checks = 1,
      .expect_tx_events = 2, .expect_tx_type = YAWT_Q_FC_STREAM_TX,
      .expect_tx_first_limit = OVERWINDOW, .expect_tx_first_consumed = OVERWINDOW,
      .expect_tx_last_limit = 2 * OVERWINDOW, .expect_tx_last_consumed = 3 * CHUNK });

  /* #11: buffered-but-not-delivered data must not grow the window. */
  _run_loss_case();

  /* #38: the library's own chunking has to address those chunks correctly. Limits
   * are wide open here so this can only fail on offsets, never on flow control. */
  _run_case("one write, several frames", (CaseCfg_t){
      .conn_limit = BIG, .stream_limit = BIG, .peer_send = MULTIFRAME,
      .split_writes = 0, .override_limits = 1 });

  /* Generation-namespaced CID lookup: endpoints coexisting in one process. */
  _run_two_clients_case();
  _run_two_servers_case();

  /* #4/#11: fc is stream-only, and the validation seam no longer erases
   * counted bytes. */
  _run_counter_case();

  gnutls_global_deinit();
  if (g_failures) {
    printf("%d check(s) failed across %d cases\n", g_failures, g_cases);
    return 1;
  }
  printf("flow control enforcement: %d cases passed\n", g_cases);
  return 0;
}
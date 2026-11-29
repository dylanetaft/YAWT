/*
 * tests/test_fc_limits.c — receive-side flow control over a real handshake.
 *
 * Two bugs, both of which need a wire to be seen:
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
 * Two processes over real UDP loopback: the parent is the client and the receiver
 * of the test data (its §4.1 enforcement is what is under test); the child is the
 * server and the sender. One process cannot host both ends: YAWT_q_con_connect
 * indexes the client's own random DCID in the process-wide _hash_odcid, so a
 * same-process server connection can never be routed the client's Initials — the
 * datagram is handed back to the client, which then fails to decrypt its own
 * packet. Two address spaces also give the two ends the separate CID namespaces
 * real peers have.
 *
 * Frame sizing is what makes the ordering observable. The #12 sender splits its
 * stream data into YAWT_Q_STREAM_CHUNK_MAX (1284) byte frames, so a 2568-byte write
 * arrives as one frame ending at 1284 and one ending at 2568. Against a
 * 2000-byte advertised limit with fc_threshold_percent at 75% (1500), the first
 * frame clears both checks and the second crosses both at once. Enforcing first
 * closes with FLOW_CONTROL_ERROR; growing first doubles the limit to 4000 and
 * lets 2568 through.
 *
 * Its own ctest rather than part of yawt_tests: it forks, binds sockets, and
 * shells out to openssl, the way the tests/integration python scripts do.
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
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <gnutls/gnutls.h>

#include "quic.h"
#include "err.h"
#include "crypt.h"
#include "quic_connection.h"
#include "impl/quic_types.h"
#include "security.h"

#define CHUNK     1284ULL        /* YAWT_Q_STREAM_CHUNK_MAX, src/quic_connection.c:1672 */
#define FC_LIMIT  2000ULL        /* 75% threshold lands at 1500, between the two frames */
#define OVERSHOOT (2 * CHUNK)    /* 2568: crosses the threshold and the limit at once */
#define NEAR      (CHUNK + 316)  /* 1600: past the threshold, inside the limit */
#define EXACT     FC_LIMIT       /* 2000: §4.1 forbids exceeding, not reaching */
#define QUIET     1000ULL        /* below both threshold and limit: nothing should happen */
#define BIG       (1ULL << 20)   /* a limit this test never approaches */
#define MULTIFRAME (2 * CHUNK + 432)  /* 3000: three frames, so the last one is a partial */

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
} Outcome_t;

static char g_tmpdir[64];
static char g_cert[128];
static char g_key[128];

static int g_fd;                     /* this process's socket */
static struct sockaddr_in g_peer;    /* where to send */
static YAWT_Q_Crypto_Cred_t *g_cred;
static YAWT_Q_Context_t *g_con;      /* parent: the client con; child: captured on connect */
static int g_is_server;
static int g_connected;
static int g_sent;
static int g_split_writes;    /* sender: one con_send_stream per CHUNK, or one call for all */
static uint64_t g_expect_bytes;
static uint64_t g_rx_stream_id;
static uint8_t g_payload[4096];
static uint8_t g_buf[2048];
static int g_failures;
static int g_cases;
static const char *g_case = "?";
static Outcome_t g_out;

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
/* One event handler for both roles                                    */
/* ------------------------------------------------------------------ */

static void _on_event(YAWT_Q_Context_t *con, YAWT_Q_EventType_t evt, YAWT_Q_EventParam_t param) {
  switch (evt) {
    case YAWT_Q_EVT_TX:
      sendto(g_fd, param.P_EVT_TX.buf, param.P_EVT_TX.len, 0,
             (const struct sockaddr *)&g_peer, sizeof(g_peer));
      break;

    case YAWT_Q_EVT_CONNECTED:
      g_connected = 1;
      if (g_is_server) g_con = con;   /* the parent keeps its own con pointer */
      break;

    case YAWT_Q_EVT_STREAM:
      /* EVT_STREAM is documented as gap-free delivery (impl/quic_types.h), so each
       * frame must begin exactly where the last one ended. A doubled offset on the
       * wire shows up here as a frame that is buffered forever instead: delivered
       * stops growing while rx_highest runs ahead of it. */
      if (param.P_EVT_STREAM.frame->offset != g_out.delivered) g_out.offset_discontiguous++;
      g_out.delivered += param.P_EVT_STREAM.frame->data_len;
      g_rx_stream_id = param.P_EVT_STREAM.frame->stream_id;
      break;

    case YAWT_Q_EVT_FLOW_CONTROL:
      g_out.fc_events++;
      g_out.fc_type = (int)param.P_EVT_FLOW_CONTROL.info->type;
      g_out.fc_current_limit = param.P_EVT_FLOW_CONTROL.info->current_limit;
      g_out.fc_consumed = param.P_EVT_FLOW_CONTROL.info->consumed;
      break;

    case YAWT_Q_EVT_CLOSE:
      /* con is being torn down; nothing may dereference it afterwards. */
      if (con == g_con) g_con = NULL;
      break;

    default:
      break;
  }
}

/* ------------------------------------------------------------------ */
/* The pump: read whatever the socket holds, then run maintenance      */
/* ------------------------------------------------------------------ */

static void _run_until(double deadline, int (*pred)(void)) {
  while (_now() < deadline) {
    struct pollfd p;
    p.fd = g_fd;
    p.events = POLLIN;
    p.revents = 0;
    if (poll(&p, 1, 5) > 0) {
      struct sockaddr_in from;
      socklen_t fl = sizeof(from);
      ssize_t r = recvfrom(g_fd, g_buf, sizeof(g_buf), 0, (struct sockaddr *)&from, &fl);
      if (r > 0) {
        YAWT_Q_PeerAddr_t addr;
        g_peer = from;
        addr.addr = &from;
        addr.len = fl;
        /* cred only matters where a connection gets created, i.e. the server side */
        YAWT_q_con_rx(g_buf, (size_t)r, g_is_server ? g_cred : NULL, &addr, _now());
      }
    }
    YAWT_q_con_maintain(_now());
    if (pred && pred()) return;
  }
}

/* Decided means the receiver closed on the overshoot, or everything it was ever
 * going to deliver has arrived. */
static int _pred_decided(void) {
  if (g_con && (g_con->state & (YAWT_Q_STATE_SELF_CLOSE_CLOSING |
                                YAWT_Q_STATE_PEER_CLOSE_DRAINING))) return 1;
  return g_out.delivered >= g_expect_bytes;
}

static int _pred_connected(void) { return g_connected; }

/* The sender is finished once the peer has closed, or once the peer is gone. */
static int _pred_finished(void) {
  if (!g_sent) return 0;
  return g_con == NULL ||
         (g_con->state & (YAWT_Q_STATE_PEER_CLOSE_DRAINING |
                          YAWT_Q_STATE_SELF_CLOSE_CLOSING)) != 0;
}

/* ------------------------------------------------------------------ */
/* Sender: the server process                                          */
/* ------------------------------------------------------------------ */

static int _server_main(uint64_t send_bytes, double deadline) {
  g_is_server = 1;
  gnutls_global_init();
  g_cred = YAWT_q_crypto_cred_new(g_cert, g_key, g_cert);
  if (!g_cred) return 2;

  YAWT_q_con_set_event_handler(_on_event);

  /* The client's first Initial creates our connection, exactly as in h3_server. */
  _run_until(deadline, _pred_connected);
  if (!g_connected || !g_con) return 3;

  /* The receiver advertised tight limits in its transport parameters. Overstate
   * them so this side's own §4.1 send gate cannot stop us: a receiver has to
   * survive a peer that ignores what it was told. */
  g_con->peer_fc.max_data = BIG;
  g_con->peer_fc.max_stream_data_bidi_local = BIG;
  g_con->peer_fc.max_stream_data_bidi_remote = BIG;

  uint64_t sid = YAWT_q_con_next_stream_id(g_con, true);

  /* The #12 cases split the write into one sub-chunk per call on purpose: a single
   * call bigger than YAWT_Q_STREAM_CHUNK_MAX hits #38 (every frame after the first
   * carries twice its intended offset), and that would answer a reassembly question
   * instead of the §4.1 ordering question these cases exist for. The #38 case asks
   * for the split to be off, and must not need it once the bug is fixed. */
  if (!g_split_writes) {
    YAWT_Q_IoVec_t iov;
    iov.buf = g_payload;
    iov.len = (size_t)send_bytes;
    if (YAWT_q_con_send_stream(g_con, sid, &iov, 1, 0) != YAWT_Q_OK) return 4;
  } else {
    uint64_t off = 0;
    while (off < send_bytes) {
      uint64_t n = send_bytes - off;
      if (n > CHUNK) n = CHUNK;
      YAWT_Q_IoVec_t iov;
      iov.buf = g_payload + off;
      iov.len = (size_t)n;
      if (YAWT_q_con_send_stream(g_con, sid, &iov, 1, 0) != YAWT_Q_OK) return 4;
      off += n;
    }
  }
  g_sent = 1;

  /* Give the peer a moment to react to what we just wrote — a §4.1 close, or the
   * MAX_DATA that follows a threshold — then stop. Nothing here waits on the
   * peer's exit, so a run is bounded by these deadlines. */
  _run_until(_now() + 1.5, _pred_finished);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Receiver: the parent, client role                                   */
/* ------------------------------------------------------------------ */

static void _snapshot(Outcome_t *out) {
  memset(out, 0, sizeof(*out));
  if (!g_con) return;
  out->closing = (g_con->state & YAWT_Q_STATE_SELF_CLOSE_CLOSING) != 0;
  out->close_code = g_con->close_code;
  out->conn_limit = g_con->local_fc.max_data;
  out->delivered = g_out.delivered;
  out->fc_events = g_out.fc_events;
  out->fc_type = g_out.fc_type;
  out->fc_current_limit = g_out.fc_current_limit;
  out->fc_consumed = g_out.fc_consumed;

  YAWT_Q_StreamUserData_t *sud = YAWT_q_con_get_stream_userdata(g_con, g_rx_stream_id);
  if (sud) {
    YAWT_Q_Stream_t *m = (YAWT_Q_Stream_t *)sud->user_data[YAWT_UD_QUIC];
    if (m) {
      out->stream_limit = m->fc.rx_max_data;
      out->rx_next = m->rx_next_offset;
      out->rx_highest = m->rx_highest_offset;
    }
  }
}

/* One end-to-end scenario: the client advertises conn_limit and stream_limit, the
 * server then writes peer_send bytes, and the caller says what the client must do
 * about it. expect_fc_event is the honest-peer half of the same ordering: crossing
 * 75% has to warn and grow even when enforcing comes first. split_writes controls
 * the sender: 1 issues one con_send_stream per CHUNK (the #12 cases, which need the
 * frames to be addressed correctly to be about flow control at all), 0 issues the
 * whole write in one call and lets the library chunk it, which is #38's subject. */
static void _run_case(const char *label, uint64_t conn_limit, uint64_t stream_limit,
                      uint64_t peer_send, int expect_close, int expect_fc_event,
                      int split_writes) {
  int failures_before = g_failures;
  g_cases++;
  int case_no = g_cases;
  g_case = label;
  g_expect_bytes = peer_send;
  g_connected = 0;
  g_sent = 0;
  g_split_writes = split_writes;
  g_rx_stream_id = 0;
  g_is_server = 0;
  g_con = NULL;
  memset(&g_out, 0, sizeof(g_out));

  struct sockaddr_in cli_sa, srv_sa;
  int cli_fd = _open_socket(&cli_sa);
  int srv_fd = _open_socket(&srv_sa);
  if (cli_fd < 0 || srv_fd < 0) { _report("could not bind loopback sockets: %s", strerror(errno)); return; }

  double t0 = _now();
  /* The child inherits this process's stdio buffer; flushing first stops it
   * replaying the parent's pending lines when freopen flushes on reopen. */
  fflush(stdout);
  fflush(stderr);
  pid_t pid = fork();
  if (pid < 0) { _report("fork failed: %s", strerror(errno)); return; }

  if (pid == 0) {
    close(cli_fd);
    g_fd = srv_fd;
    g_peer = srv_sa;   /* replaced by the client's real address with its first packet */
    memset(g_payload, 0x5a, sizeof(g_payload));

    /* Keep the sender's library logging out of the parent's result, but on disk
     * for when a case fails. */
    char logpath[192];
    snprintf(logpath, sizeof(logpath), "%s/sender-%d.log", g_tmpdir, case_no);
    if (freopen(logpath, "w", stdout)) dup2(fileno(stdout), fileno(stderr));
    _exit(_server_main(peer_send, t0 + 5.0));
  }

  close(srv_fd);
  g_fd = cli_fd;
  g_peer = srv_sa;

  gnutls_global_init();
  g_cred = YAWT_q_crypto_cred_new(NULL, NULL, g_cert);   /* trust only the test cert */
  if (!g_cred) { _report("client credentials failed"); return; }

  YAWT_Q_FlowControl_t fc = *YAWT_q_security_get_default_fc();
  fc.max_data = conn_limit;
  fc.max_stream_data_bidi_remote = stream_limit;

  YAWT_Q_Con_Create_Info_t info;
  memset(&info, 0, sizeof(info));
  info.is_server = 0;
  info.cred = g_cred;
  info.peer_addr.addr = &g_peer;
  info.peer_addr.len = sizeof(g_peer);
  info.hostname = "localhost";
  info.local_fc = &fc;

  YAWT_q_con_set_event_handler(_on_event);
  g_con = YAWT_q_con_connect(&info, _now());
  if (!g_con) { _report("YAWT_q_con_connect failed"); return; }

  _run_until(_now() + 4.0, _pred_connected);
  if (!g_connected) { _report("handshake did not complete"); return; }

  _run_until(t0 + 5.0, _pred_decided);

  Outcome_t snap;
  _snapshot(&snap);

  /* Keep the socket turning so a queued CONNECTION_CLOSE actually reaches the peer. */
  _run_until(_now() + 0.5, NULL);

  if (expect_close) {
    _expect(snap.closing,
            "peer wrote %llu bytes past the advertised limit and was forgiven "
            "(stream limit %llu, connection limit %llu, delivered %llu)",
            (unsigned long long)peer_send, (unsigned long long)snap.stream_limit,
            (unsigned long long)snap.conn_limit, (unsigned long long)snap.delivered);
    _expect(snap.close_code == YAWT_Q_ERR_FLOW_CONTROL_ERROR,
            "close code is 0x%llx, expected FLOW_CONTROL_ERROR (0x%llx)",
            (unsigned long long)snap.close_code,
            (unsigned long long)YAWT_Q_ERR_FLOW_CONTROL_ERROR);
    _expect(snap.stream_limit == stream_limit,
            "stream limit was raised to %llu instead of being enforced at %llu",
            (unsigned long long)snap.stream_limit, (unsigned long long)stream_limit);
    _expect(snap.conn_limit == conn_limit,
            "connection limit was raised to %llu instead of being enforced at %llu",
            (unsigned long long)snap.conn_limit, (unsigned long long)conn_limit);
    _expect(snap.fc_events == 0,
            "the frame that broke the limit also fired %d flow-control event(s)",
            snap.fc_events);
  } else {
    _expect(!snap.closing, "an honest peer was closed with code 0x%llx",
            (unsigned long long)snap.close_code);
    _expect(snap.delivered == peer_send, "delivered %llu of %llu bytes",
            (unsigned long long)snap.delivered, (unsigned long long)peer_send);

    /* Offset integrity, the #38 invariant. Both hold for every honest peer: the
     * highest offset the wire claimed is the size of the write (a doubled offset
     * pushes it past the end and strands the tail as a gap), and nothing was
     * delivered out of order. */
    _expect(snap.rx_highest == peer_send,
            "peer frames reached offset %llu for a %llu byte write: offsets doubled on the wire (#38)",
            (unsigned long long)snap.rx_highest, (unsigned long long)peer_send);
    _expect(snap.rx_next == peer_send, "reassembly stopped at %llu of %llu bytes",
            (unsigned long long)snap.rx_next, (unsigned long long)peer_send);
    _expect(snap.offset_discontiguous == 0,
            "%d delivered frame(s) did not start where the previous one ended",
            snap.offset_discontiguous);

    if (expect_fc_event) {
      _expect(snap.fc_events >= 1, "crossing the 75%% threshold fired no flow-control event");
      _expect(snap.fc_type == YAWT_Q_FC_STREAM_RX,
              "flow-control event type %d, expected STREAM_RX", snap.fc_type);
      _expect(snap.fc_current_limit == stream_limit,
              "event reported current_limit %llu, expected the pre-raise %llu",
              (unsigned long long)snap.fc_current_limit, (unsigned long long)stream_limit);
      _expect(snap.fc_consumed == peer_send, "event reported consumed %llu, expected %llu",
              (unsigned long long)snap.fc_consumed, (unsigned long long)peer_send);
      _expect(snap.stream_limit == stream_limit * 2,
              "window was not grown for an honest peer: rx_max_data %llu, expected %llu",
              (unsigned long long)snap.stream_limit, (unsigned long long)(stream_limit * 2));
    } else {
      _expect(snap.stream_limit == stream_limit,
              "stream limit moved to %llu without the threshold being crossed",
              (unsigned long long)snap.stream_limit);
      _expect(snap.fc_events == 0, "flow-control fired %d event(s) below the threshold",
              snap.fc_events);
    }
  }

  int status = 0;
  if (waitpid(pid, &status, 0) < 0) {
    _report("waitpid: %s", strerror(errno));
  } else if (!WIFEXITED(status)) {
    _report("sender terminated by signal");
  } else if (WEXITSTATUS(status) != 0) {
    const char *why = "unknown";
    if (WEXITSTATUS(status) == 2) why = "could not load server credentials";
    else if (WEXITSTATUS(status) == 3) why = "handshake never completed on the sender";
    else if (WEXITSTATUS(status) == 4) why = "send_stream rejected the write";
    _report("sender exited %d (%s); its log: %s/sender-%d.log", WEXITSTATUS(status), why,
            g_tmpdir, case_no);
  }

  if (g_con) YAWT_q_con_free(&g_con);
  g_con = NULL;
  close(cli_fd);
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
  char path[192];
  for (int i = 1; i <= g_cases; i++) {
    snprintf(path, sizeof(path), "%s/sender-%d.log", g_tmpdir, i);
    unlink(path);
  }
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

  /* #12: a frame that breaks the limit has to be caught before the auto-raise
   * can forgive it, at both levels of §4.1. */
  _run_case("stream limit overshoot", BIG, FC_LIMIT, OVERSHOOT, 1, 0, 1);
  _run_case("connection limit overshoot", FC_LIMIT, BIG, OVERSHOOT, 1, 0, 1);

  /* And enforcing first must cost an honest peer nothing. */
  _run_case("threshold warns and grows", BIG, FC_LIMIT, NEAR, 0, 1, 1);
  _run_case("exactly at the limit is legal", BIG, FC_LIMIT, EXACT, 0, 1, 1);
  _run_case("below the threshold stays quiet", BIG, FC_LIMIT, QUIET, 0, 0, 1);

  /* #38: the library's own chunking has to address those chunks correctly. Limits
   * are wide open here so this can only fail on offsets, never on flow control. */
  _run_case("one write, several frames", BIG, BIG, MULTIFRAME, 0, 0, 0);

  if (g_failures) {
    printf("%d check(s) failed across %d cases\n", g_failures, g_cases);
    return 1;
  }
  printf("flow control enforcement: %d cases passed\n", g_cases);
  return 0;
}

/*
 * tests/test_stream_lifecycle.c — C_BUGS_ADDRESSED.md #2 over a real handshake.
 *
 * Streams must be reclaimed, MAX_STREAMS must be granted, and frames for
 * not-yet-open or already-closed streams must follow one simple model:
 *
 *   - Locally initiated streams allocate metadata lazily on first send or
 *     reset; next_stream_id only advances a counter. Peer-initiated streams
 *     materialize the whole lower range when a frame names a higher ID
 *     (RFC 9000 §2.1), and the stream limit is enforced: an ID past the
 *     advertised MAX_STREAMS closes with STREAM_LIMIT_ERROR.
 *   - Direction and frame-state compliance is not policed. A reaped peer
 *     stream below the watermark is ignored, so a late frame cannot resurrect
 *     it; a tombstone is ignored until the grace expires.
 *   - When both directions are terminal and TX is ACKed, the stream closes:
 *     MAX_STREAMS is granted, final-size credit moves to the connection meter,
 *     and EVT_STREAM_CLOSE fires. The entry stays as a small tombstone for the
 *     configured grace (default 10s), extended to at least 2*smoothed_rtt,
 *     then is reaped. Reaping must not move flow-control state.
 *   - RESET_STREAM carries the final size, which is the connection-level credit
 *     consumed even when the data never arrived.
 *
 * Single process over real UDP loopback, like tests/test_fc_limits.c: the test
 * hosts the client and the server in one process. It is its own ctest because
 * it binds sockets and shells out to openssl for a short-lived certificate.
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

#define BIG (1ULL << 20)

typedef struct {
  int fd;
  struct sockaddr_in sa;
  YAWT_Q_Crypto_Cred_t *cred;
  YAWT_Q_Endpoint_t ep;
} Srv_t;

typedef struct {
  int cli_fd;
  struct sockaddr_in cli_sa;
  YAWT_Q_Crypto_Cred_t *cred;
  YAWT_Q_Endpoint_t ep;
  Srv_t *srv;
  YAWT_Q_Context_t *con;      /* client; NULL once closed/freed */
  YAWT_Q_Context_t *srv_con;  /* server; NULL once closed/freed */
  int connected;
  int srv_connected;

  unsigned client_close_events;
  uint64_t client_closed_ids[16];

  int reset_seen;
  uint64_t reset_id;
  int drop_large_tx;   /* server: drop the next TX packet larger than 1000 bytes */
} Pair_t;

static char g_tmpdir[64];
static char g_cert[128];
static char g_key[128];
static Srv_t g_srv;
static Pair_t g_pair;
static int g_failures;
static int g_cases;
static const char *g_case = "?";
static uint64_t g_advertise_max_data;   /* 0 = default */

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

static int _open_socket(struct sockaddr_in *sa) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  memset(sa, 0, sizeof(*sa));
  sa->sin_family = AF_INET;
  sa->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sa->sin_port = 0;
  if (bind(fd, (struct sockaddr *)sa, sizeof(*sa)) < 0) {
    close(fd);
    return -1;
  }
  socklen_t sl = sizeof(*sa);
  if (getsockname(fd, (struct sockaddr *)sa, &sl) < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static void _cleanup(void) {
  if (!g_tmpdir[0]) return;
  char cmd[256];
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_tmpdir);
  if (system(cmd) != 0) { /* best effort */ }
  g_tmpdir[0] = '\0';
}

/* Same approach as tests/test_fc_limits.c: a fresh self-signed CN=localhost
 * cert, because the client verifies the chain. */
static int _make_cert(void) {
  strcpy(g_tmpdir, "/tmp/yawt_stream_XXXXXX");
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

static Pair_t *_pair_for(YAWT_Q_Context_t *con) {
  if (!con) return NULL;
  /* One pair per process: any live connection belongs to it. During the
   * handshake the server connection is not captured yet, and its first EVT_TX
   * must still be routed to the server socket. */
  return &g_pair;
}

static void _on_event(YAWT_Q_Context_t *con, YAWT_Q_EventType_t evt,
                      YAWT_Q_EventParam_t param) {
  /* A stateless Retry has con == NULL; route it to the server socket. */
  if (evt == YAWT_Q_EVT_TX && !con) {
    Srv_t *srv = (Srv_t *)param.P_EVT_TX.endpoint_user_data;
    if (srv) {
      sendto(srv->fd, param.P_EVT_TX.buf, param.P_EVT_TX.len, 0,
             (const struct sockaddr *)param.P_EVT_TX.peer->addr,
             param.P_EVT_TX.peer->len);
    }
    return;
  }
  if (!con) return;

  /* Adopt the client connection on its first synchronous EVT_TX. */
  if (evt == YAWT_Q_EVT_TX && con->role == YAWT_Q_ROLE_CLIENT && !g_pair.con) {
    g_pair.con = con;
  }
  if (!g_pair.con && evt == YAWT_Q_EVT_CONNECTED && con->role == YAWT_Q_ROLE_CLIENT) {
    g_pair.con = con;
  }

  Pair_t *p = _pair_for(con);
  if (!p) return;
  int is_client = (con == p->con) || (con->role == YAWT_Q_ROLE_CLIENT);

  switch (evt) {
    case YAWT_Q_EVT_TX:
      if (!is_client && p->drop_large_tx > 0 && param.P_EVT_TX.len > 1000) {
        p->drop_large_tx--;
        break;
      }
      sendto(is_client ? p->cli_fd : p->srv->fd,
             param.P_EVT_TX.buf, param.P_EVT_TX.len, 0,
             (const struct sockaddr *)con->peer_addr.addr, con->peer_addr.len);
      break;

    case YAWT_Q_EVT_CONNECTED:
      if (is_client) {
        p->connected = 1;
      } else {
        p->srv_con = con;
        p->srv_connected = 1;
      }
      break;

    case YAWT_Q_EVT_STREAM_CLOSE: {
      YAWT_Q_StreamUserData_t *sud = param.P_EVT_STREAM_CLOSE.stream_ud;
      if (is_client && sud && p->client_close_events < 16) {
        p->client_closed_ids[p->client_close_events] = sud->stream_id;
      }
      if (is_client) p->client_close_events++;
      break;
    }

    case YAWT_Q_EVT_STREAM_RESET:
      if (is_client) {
        p->reset_seen = 1;
        p->reset_id = param.P_EVT_STREAM_RESET.stream_id;
      }
      break;

    case YAWT_Q_EVT_CLOSE:
      if (con == p->con) p->con = NULL;
      if (con == p->srv_con) p->srv_con = NULL;
      break;

    default:
      break;
  }
}

static void _pump(double seconds, int (*pred)(void)) {
  double deadline = _now() + seconds;
  while (_now() < deadline) {
    struct pollfd fds[2] = {
      { .fd = g_srv.fd, .events = POLLIN, .revents = 0 },
      { .fd = g_pair.cli_fd, .events = POLLIN, .revents = 0 },
    };
    if (poll(fds, 2, 5) > 0) {
      uint8_t buf[2048];
      for (int k = 0; k < 2; k++) {
        if (!(fds[k].revents & POLLIN)) continue;
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t r = recvfrom(fds[k].fd, buf, sizeof(buf), 0,
                             (struct sockaddr *)&from, &fl);
        if (r <= 0) continue;
        YAWT_Q_PeerAddr_t addr = { .addr = &from, .len = fl };
        if (k == 0) YAWT_q_con_rx(&g_srv.ep, buf, (size_t)r, &addr, _now());
        else        YAWT_q_con_rx(&g_pair.ep, buf, (size_t)r, &addr, _now());
      }
    }
    YAWT_q_con_maintain(_now());
    if (pred && pred()) return;
  }
}

static int _pred_all_connected(void) {
  return g_pair.connected && g_pair.srv_connected;
}

static int _client_closed(uint64_t id) {
  for (unsigned i = 0; i < g_pair.client_close_events && i < 16; i++) {
    if (g_pair.client_closed_ids[i] == id) return 1;
  }
  return 0;
}

static YAWT_Q_Stream_t *_stream(const YAWT_Q_Context_t *con, uint64_t id) {
  if (!con) return NULL;
  YAWT_Q_StreamUserData_t *sud = YAWT_q_con_get_stream_userdata((YAWT_Q_Context_t *)con, id);
  return sud ? (YAWT_Q_Stream_t *)sud->user_data[YAWT_UD_QUIC] : NULL;
}

static void _begin(const char *label) {
  g_cases++;
  g_case = label;
  memset(&g_pair, 0, sizeof(g_pair));
  memset(&g_srv, 0, sizeof(g_srv));
  g_srv.fd = -1;
  g_pair.cli_fd = -1;
  g_pair.srv = &g_srv;
}

static int _srv_up(void) {
  g_srv.fd = _open_socket(&g_srv.sa);
  if (g_srv.fd < 0) { _report("could not bind server socket: %s", strerror(errno)); return 0; }
  g_srv.cred = YAWT_q_crypto_cred_new(g_cert, g_key, g_cert);
  if (!g_srv.cred) { _report("server credentials failed"); return 0; }
  g_srv.ep = (YAWT_Q_Endpoint_t){
    .role = YAWT_Q_ROLE_SERVER,
    .cred = g_srv.cred,
    .user_data = &g_srv,
  };
  return 1;
}

static int _pair_up(void) {
  g_pair.cli_fd = _open_socket(&g_pair.cli_sa);
  if (g_pair.cli_fd < 0) { _report("could not bind client socket: %s", strerror(errno)); return 0; }
  g_pair.cred = YAWT_q_crypto_cred_new(NULL, NULL, g_cert);
  if (!g_pair.cred) { _report("client credentials failed"); return 0; }
  g_pair.ep = (YAWT_Q_Endpoint_t){
    .role = YAWT_Q_ROLE_CLIENT,
    .cred = g_pair.cred,
    .user_data = &g_pair,
  };

  YAWT_Q_Con_Create_Info_t info;
  memset(&info, 0, sizeof(info));
  info.peer_addr.addr = &g_srv.sa;
  info.peer_addr.len = sizeof(g_srv.sa);
  info.hostname = "localhost";
  YAWT_Q_FlowControl_t fc = *YAWT_q_security_get_default_fc();
  if (g_advertise_max_data) {
    fc.max_data = g_advertise_max_data;
    info.local_fc = &fc;
  }
  if (YAWT_q_con_connect(&g_pair.ep, &info, _now()) != YAWT_Q_OK) {
    _report("YAWT_q_con_connect failed");
    return 0;
  }
  return 1;
}

static void _case_end(void) {
  if (g_pair.con) YAWT_q_con_free(&g_pair.con);
  if (g_pair.srv_con) YAWT_q_con_free(&g_pair.srv_con);
  if (g_pair.cred) YAWT_q_crypto_cred_free(&g_pair.cred);
  if (g_srv.cred) YAWT_q_crypto_cred_free(&g_srv.cred);
  if (g_pair.cli_fd >= 0) close(g_pair.cli_fd);
  if (g_srv.fd >= 0) close(g_srv.fd);
  g_pair.con = NULL;
  g_pair.srv_con = NULL;
  g_pair.cred = NULL;
  g_srv.cred = NULL;
  g_pair.cli_fd = -1;
  g_srv.fd = -1;
}

static void _start(const char *label) {
  _begin(label);
  YAWT_q_con_set_event_handler(_on_event);
  if (!_srv_up() || !_pair_up()) { _case_end(); return; }
  _pump(5.0, _pred_all_connected);
  if (!_pred_all_connected()) _report("handshake did not complete");
}

/* ------------------------------------------------------------------ */
/* Case 1: peer auto-create through the high ID, close, MAX_STREAMS,   */
/* tombstone, reap.                                                     */
/* ------------------------------------------------------------------ */

static uint64_t g_want_stream;
static int _pred_stream_fin(void) {
  YAWT_Q_Stream_t *m = _stream(g_pair.con, g_want_stream);
  return m && (m->state & YAWT_Q_STREAM_FIN_RECEIVED);
}

static int _pred_stream_closed(void) {
  YAWT_Q_Stream_t *m = _stream(g_pair.con, g_want_stream);
  return m && m->close_time >= 0.0;
}

static void _run_peer_close_case(void) {
  _start("peer auto-create, close grants MAX_STREAMS, reap is memory only");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *srv = g_pair.srv_con;
  YAWT_Q_Context_t *cli = g_pair.con;

  /* next_stream_id only allocates an ID; metadata appears on first use. */
  uint64_t reserved = YAWT_q_con_next_stream_id(srv, true);
  _expect(YAWT_q_con_get_stream_userdata(srv, reserved) == NULL,
          "next_stream_id preallocated stream %lu", (unsigned long long)reserved);

  /* Use a later ID of the same type. The sender allocates only the ID it
   * actually sends on; the receiver materializes every lower peer stream. */
  uint64_t sid = YAWT_Q_S_BIDI + 3 * 4;   /* 13 */
  g_want_stream = sid;
  const uint8_t payload[] = "x";
  YAWT_Q_IoVec_t iov = { .buf = payload, .len = 1 };
  YAWT_Err_t err = YAWT_q_con_send_stream(srv, sid, &iov, 1, 1);
  _expect(err == YAWT_Q_OK, "server send_stream(%lu) failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));
  /* The sender allocates only the ID it actually sends on. */
  _expect(YAWT_q_con_get_stream_userdata(srv, sid) != NULL,
          "server did not allocate sent stream %lu", (unsigned long long)sid);
  _expect(YAWT_q_con_get_stream_userdata(srv, YAWT_Q_S_BIDI + 4) == NULL,
          "server pre-created skipped lower stream %lu",
          (unsigned long long)(YAWT_Q_S_BIDI + 4));
  _expect(YAWT_q_con_get_stream_userdata(srv, YAWT_Q_S_BIDI + 8) == NULL,
          "server pre-created skipped lower stream %lu",
          (unsigned long long)(YAWT_Q_S_BIDI + 8));
  _expect(srv->streams.next_local_stream_id_bidi == YAWT_Q_S_BIDI + 4 * 4,
          "server stream counter is %lu, expected %lu",
          (unsigned long long)srv->streams.next_local_stream_id_bidi,
          (unsigned long long)(YAWT_Q_S_BIDI + 4 * 4));

  _pump(5.0, _pred_stream_fin);
  _expect(_pred_stream_fin(), "client never received FIN on stream %lu", (unsigned long long)sid);

  YAWT_Q_Stream_t *m = _stream(cli, sid);
  _expect(m != NULL, "client did not create stream %lu", (unsigned long long)sid);
  if (m) {
    _expect(m->rx_next_offset == 1, "stream %lu delivered %lu bytes, expected 1",
            (unsigned long long)sid, (unsigned long long)m->rx_next_offset);
    _expect(m->rx_final_size == 1, "stream %lu final size %lu, expected 1",
            (unsigned long long)sid, (unsigned long long)m->rx_final_size);
  }
  /* RFC 9000 §2.1: naming stream 13 opens the lower server-bidi streams too.
   * The receiver materializes the whole range, so the watermark is exact. */
  _expect(cli->streams.peer_opened_bidi == 4,
          "client peer watermark is %lu, expected 4",
          (unsigned long long)cli->streams.peer_opened_bidi);
  for (uint64_t lower = YAWT_Q_S_BIDI; lower < sid; lower += 4) {
    YAWT_Q_Stream_t *lower_m = _stream(cli, lower);
    _expect(lower_m != NULL, "client did not materialize lower stream %lu",
            (unsigned long long)lower);
    if (lower_m) {
      _expect(lower_m->rx_next_offset == 0 && lower_m->rx_highest_offset == 0,
              "implicit stream %lu has data (next=%lu highest=%lu)",
              (unsigned long long)lower,
              (unsigned long long)lower_m->rx_next_offset,
              (unsigned long long)lower_m->rx_highest_offset);
      _expect(lower_m->close_time < 0.0, "implicit stream %lu is already closed",
              (unsigned long long)lower);
    }
  }

  /* Finish our send half. */
  err = YAWT_q_con_send_stream(cli, sid, NULL, 0, 1);
  _expect(err == YAWT_Q_OK, "client FIN on stream %lu failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  _pump(5.0, _pred_stream_closed);
  _expect(_pred_stream_closed(), "stream %lu never closed", (unsigned long long)sid);
  _expect(_client_closed(sid), "client EVT_STREAM_CLOSE did not fire for stream %lu",
          (unsigned long long)sid);

  uint64_t max_before = YAWT_q_security_get_default_fc()->max_streams_bidi;
  _expect(cli->local_fc.max_streams_bidi == max_before + 1,
          "local MAX_STREAMS(bidi) is %lu, expected %lu",
          (unsigned long long)cli->local_fc.max_streams_bidi,
          (unsigned long long)(max_before + 1));
  _expect(cli->streams.rx_closed_final_size_sum == 1,
          "closed-stream credit is %lu, expected final size 1",
          (unsigned long long)cli->streams.rx_closed_final_size_sum);

  /* The MAX_STREAMS frame must reach the peer at close, not at reap. */
  _pump(2.0, NULL);
  _expect(g_pair.srv_con && g_pair.srv_con->peer_fc.max_streams_bidi == max_before + 1,
          "server saw MAX_STREAMS(bidi) = %lu, expected %lu",
          g_pair.srv_con ? (unsigned long long)g_pair.srv_con->peer_fc.max_streams_bidi : 0,
          (unsigned long long)(max_before + 1));

  /* Still a tombstone. With the default 10s policy grace and an 11s age, a
   * 6s RTT keeps it for the 2*RTT floor; once the RTT sample is gone, the
   * policy grace applies and it reaps. Reaping must not move connection
   * credit. */
  m = _stream(cli, sid);
  _expect(m != NULL, "closed stream %lu was reaped before the grace period",
          (unsigned long long)sid);
  if (m) {
    m->close_time = _now() - 11.0;
    cli->smoothed_rtt = 6.0;
    YAWT_q_con_maintain(_now());
    _expect(YAWT_q_con_get_stream_userdata(cli, sid) != NULL,
            "stream %lu was reaped before 2*RTT", (unsigned long long)sid);
    cli->smoothed_rtt = 0.0;
    YAWT_q_con_maintain(_now());
    _expect(YAWT_q_con_get_stream_userdata(cli, sid) == NULL,
            "stream %lu was not reaped after the grace period", (unsigned long long)sid);
    _expect(cli->streams.rx_closed_final_size_sum == 1,
            "reaping changed closed-stream credit to %lu",
            (unsigned long long)cli->streams.rx_closed_final_size_sum);
    _expect(cli->streams.peer_opened_bidi == 4,
            "reaping changed the peer watermark to %lu",
            (unsigned long long)cli->streams.peer_opened_bidi);
  }

  _case_end();
}

/* ------------------------------------------------------------------ */
/* Case 2: RESET_STREAM final size is the credit consumed, even when   */
/* most of the data never arrived.                                     */
/* ------------------------------------------------------------------ */

static uint64_t g_reset_bytes;
static int _pred_sent(void) {
  YAWT_Q_Stream_t *m = _stream(g_pair.srv_con, g_want_stream);
  return m && m->tx_sent_offset == g_reset_bytes;
}

static int _pred_reset_seen(void) {
  return g_pair.reset_seen;
}

static void _run_reset_credit_case(void) {
  _start("RESET_STREAM final size is the connection credit consumed");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *srv = g_pair.srv_con;
  YAWT_Q_Context_t *cli = g_pair.con;
  uint64_t sid = YAWT_Q_S_BIDI + 4 * 4;   /* 17 */
  g_want_stream = sid;
  g_reset_bytes = 1500;

  uint8_t payload[1500];
  memset(payload, 0x33, sizeof(payload));
  YAWT_Q_IoVec_t iov = { .buf = payload, .len = sizeof(payload) };
  /* Drop the first data packet. The 216-byte tail still arrives at offset 1284
   * and is buffered behind the gap, so delivered stays 0 while the final size
   * is 1500. */
  g_pair.drop_large_tx = 1;
  YAWT_Err_t err = YAWT_q_con_send_stream(srv, sid, &iov, 1, 0);
  _expect(err == YAWT_Q_OK, "server send_stream(%lu) failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  _pump(5.0, _pred_sent);
  _expect(_pred_sent(), "server never placed all %lu bytes in packets",
          (unsigned long long)g_reset_bytes);

  /* The reset final size is the highest offset actually sent. */
  err = YAWT_q_con_reset_stream(srv, sid, 42);
  _expect(err == YAWT_Q_OK, "server reset_stream(%lu) failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  _pump(5.0, _pred_reset_seen);
  _expect(g_pair.reset_seen && g_pair.reset_id == sid,
          "client did not see RESET_STREAM for stream %lu", (unsigned long long)sid);

  YAWT_Q_Stream_t *m = _stream(cli, sid);
  _expect(m != NULL, "client did not create reset stream %lu", (unsigned long long)sid);
  if (m) {
    _expect(m->rx_final_size == g_reset_bytes,
            "RX final size is %lu, expected %lu",
            (unsigned long long)m->rx_final_size, (unsigned long long)g_reset_bytes);
  }

  /* Finish our send half so the stream can close. */
  err = YAWT_q_con_send_stream(cli, sid, NULL, 0, 1);
  _expect(err == YAWT_Q_OK, "client FIN on stream %lu failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  _pump(5.0, _pred_stream_closed);
  _expect(_pred_stream_closed(), "reset stream %lu never closed", (unsigned long long)sid);
  if (m) {
    _expect(m->rx_final_size == g_reset_bytes,
            "closed stream final size %lu, expected %lu",
            (unsigned long long)m->rx_final_size, (unsigned long long)g_reset_bytes);
    _expect(m->rx_next_offset == 0,
            "delivered %lu bytes; the large data packet was supposed to be dropped",
            (unsigned long long)m->rx_next_offset);
    _expect(m->rx_highest_offset == g_reset_bytes,
            "highest received offset %lu, expected the buffered tail to reach %lu",
            (unsigned long long)m->rx_highest_offset, (unsigned long long)g_reset_bytes);
  }
  _expect(cli->streams.rx_closed_final_size_sum == g_reset_bytes,
          "closed-stream credit %lu, expected final size %lu",
          (unsigned long long)cli->streams.rx_closed_final_size_sum,
          (unsigned long long)g_reset_bytes);

  _case_end();
}

/* ------------------------------------------------------------------ */
/* Case 3: a peer stream past our advertised limit is rejected with    */
/* STREAM_LIMIT_ERROR; no metadata is allocated for it.                */
/* ------------------------------------------------------------------ */

static int _pred_client_closing(void) {
  return g_pair.con &&
         (g_pair.con->state & YAWT_Q_STATE_SELF_CLOSE_CLOSING);
}

static void _run_limit_case(void) {
  _start("peer stream past MAX_STREAMS closes with STREAM_LIMIT_ERROR");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *cli = g_pair.con;
  YAWT_Q_Context_t *srv = g_pair.srv_con;
  /* Simulate a peer that ignores the advertised limit: lower the client's
   * live limit so server-bidi index 3 is out of budget. */
  cli->local_fc.max_streams_bidi = 1;

  const uint8_t payload[] = "x";
  YAWT_Q_IoVec_t iov = { .buf = payload, .len = 1 };
  /* Server-initiated bidi stream index 3: (13 >> 2) = 3 >= 1. */
  uint64_t sid = YAWT_Q_S_BIDI + 3 * 4;
  g_want_stream = sid;
  YAWT_Err_t err = YAWT_q_con_send_stream(srv, sid, &iov, 1, 1);
  _expect(err == YAWT_Q_OK, "server send_stream failed: %s", YAWT_err_str(err));

  _pump(2.0, _pred_client_closing);
  _expect(_pred_client_closing(), "client did not close on an over-limit peer stream");
  if (g_pair.con) {
    _expect(g_pair.con->close_code == YAWT_Q_ERR_STREAM_LIMIT_ERROR,
            "close code 0x%llx, expected STREAM_LIMIT_ERROR (0x%llx)",
            (unsigned long long)g_pair.con->close_code,
            (unsigned long long)YAWT_Q_ERR_STREAM_LIMIT_ERROR);
    _expect(YAWT_q_con_get_stream_userdata(g_pair.con, sid) == NULL,
            "client allocated over-limit stream %lu", (unsigned long long)sid);
    _expect(g_pair.con->streams.peer_opened_bidi == 0,
            "client advanced the peer watermark to %lu",
            (unsigned long long)g_pair.con->streams.peer_opened_bidi);
    _expect(g_pair.con->local_fc.max_streams_bidi == 1,
            "client changed its advertised limit to %lu",
            (unsigned long long)g_pair.con->local_fc.max_streams_bidi);
  }

  _case_end();
}

/* ------------------------------------------------------------------ */
/* Case 4: a RESET_STREAM final size that breaks the connection-level  */
/* limit is FLOW_CONTROL_ERROR even though no data arrived.            */
/* ------------------------------------------------------------------ */

static void _run_reset_conn_limit_case(void) {
  g_advertise_max_data = 100;
  _start("RESET_STREAM final size past connection MAX_DATA closes with FLOW_CONTROL_ERROR");
  g_advertise_max_data = 0;
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *srv = g_pair.srv_con;
  YAWT_Q_Context_t *cli = g_pair.con;
  uint64_t sid = YAWT_Q_S_BIDI + 5 * 4;   /* 21 */
  g_want_stream = sid;

  /* The peer ignores the advertised 100-byte connection window. */
  srv->peer_fc.max_data = BIG;

  uint8_t payload[1000];
  memset(payload, 0x44, sizeof(payload));
  YAWT_Q_IoVec_t iov = { .buf = payload, .len = sizeof(payload) };
  /* Drop the only data packet: the receiver must see final size 1000 with no
   * bytes consumed on the stream. */
  g_pair.drop_large_tx = 1;
  YAWT_Err_t err = YAWT_q_con_send_stream(srv, sid, &iov, 1, 0);
  _expect(err == YAWT_Q_OK, "server send_stream(%lu) failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  g_reset_bytes = sizeof(payload);
  _pump(5.0, _pred_sent);
  _expect(_pred_sent(), "server never placed %lu bytes in packets",
          (unsigned long long)g_reset_bytes);

  err = YAWT_q_con_reset_stream(srv, sid, 42);
  _expect(err == YAWT_Q_OK, "server reset_stream(%lu) failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  _pump(5.0, _pred_client_closing);
  _expect(_pred_client_closing(), "client did not close on an oversized reset final size");
  if (g_pair.con) {
    _expect(g_pair.con->close_code == YAWT_Q_ERR_FLOW_CONTROL_ERROR,
            "close code 0x%llx, expected FLOW_CONTROL_ERROR (0x%llx)",
            (unsigned long long)g_pair.con->close_code,
            (unsigned long long)YAWT_Q_ERR_FLOW_CONTROL_ERROR);
    YAWT_Q_Stream_t *m = _stream(g_pair.con, sid);
    _expect(m != NULL && m->rx_highest_offset == 0,
            "stream meter moved (%lu bytes); the data packet was not dropped",
            m ? (unsigned long long)m->rx_highest_offset : 0);
    _expect(m && m->fc.rx_max_data > g_reset_bytes,
            "stream limit %lu did not allow the final size %lu: wrong check fired",
            m ? (unsigned long long)m->fc.rx_max_data : 0,
            (unsigned long long)g_reset_bytes);
  }

  _case_end();
}

/* ------------------------------------------------------------------ */
/* Case 5: RESET final size charges the hard connection meter, and    */
/* RX limit updates are frozen after reset.                           */
/* ------------------------------------------------------------------ */

static void _run_reset_hard_meter_case(void) {
  g_advertise_max_data = 2000;
  _start("RESET final size charges the connection hard meter");
  g_advertise_max_data = 0;
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *srv = g_pair.srv_con;
  YAWT_Q_Context_t *cli = g_pair.con;
  uint64_t sid = YAWT_Q_S_BIDI + 6 * 4;   /* 25 */
  g_want_stream = sid;
  g_reset_bytes = 1000;

  uint8_t payload[1000];
  memset(payload, 0x55, sizeof(payload));
  YAWT_Q_IoVec_t iov = { .buf = payload, .len = sizeof(payload) };

  /* Drop the only data packet, so the receiver sees final size 1000 with
   * rx_highest_offset still 0. */
  g_pair.drop_large_tx = 1;
  YAWT_Err_t err = YAWT_q_con_send_stream(srv, sid, &iov, 1, 0);
  _expect(err == YAWT_Q_OK, "server send_stream(%lu) failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  _pump(5.0, _pred_sent);
  _expect(_pred_sent(), "server never placed all %lu bytes in packets",
          (unsigned long long)g_reset_bytes);

  err = YAWT_q_con_reset_stream(srv, sid, 42);
  _expect(err == YAWT_Q_OK, "server reset_stream(%lu) failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  _pump(5.0, _pred_reset_seen);
  _expect(g_pair.reset_seen && g_pair.reset_id == sid,
          "client did not see RESET_STREAM for stream %lu", (unsigned long long)sid);

  YAWT_Q_Stream_t *m = _stream(cli, sid);
  _expect(m != NULL, "client did not create reset stream %lu", (unsigned long long)sid);
  if (m) {
    _expect(m->state & YAWT_Q_STREAM_RESET_RECEIVED,
            "stream %lu did not enter RESET_RECEIVED", (unsigned long long)sid);
    _expect(m->rx_final_size == g_reset_bytes,
            "RX final size is %lu, expected %lu",
            (unsigned long long)m->rx_final_size, (unsigned long long)g_reset_bytes);
    _expect(m->rx_highest_offset == g_reset_bytes,
            "RX FC meter is %lu, expected final size %lu",
            (unsigned long long)m->rx_highest_offset, (unsigned long long)g_reset_bytes);
    _expect(m->rx_next_offset == 0,
            "delivered %lu bytes; the data packet was dropped",
            (unsigned long long)m->rx_next_offset);

    /* RX limit updates are frozen after reset. */
    uint64_t limit = m->fc.rx_max_data;
    YAWT_q_con_set_stream_rx_limit(cli, sid, limit + 100000);
    _expect(m->fc.rx_max_data == limit,
            "set_stream_rx_limit moved the reset stream limit from %lu to %lu",
            (unsigned long long)limit, (unsigned long long)m->fc.rx_max_data);
  }
  _expect(cli->stats.fc_rx_bytes == g_reset_bytes,
          "connection hard meter is %lu, expected final size %lu",
          (unsigned long long)cli->stats.fc_rx_bytes,
          (unsigned long long)g_reset_bytes);

  /* Bypass the server's own send window and push the client past MAX_DATA.
   * The reset already consumed 1000, so 1100 more must close. */
  srv->peer_fc.max_data = BIG;
  uint64_t sid2 = YAWT_Q_S_BIDI + 7 * 4;   /* 29 */
  uint8_t more[1100];
  memset(more, 0x66, sizeof(more));
  YAWT_Q_IoVec_t iov2 = { .buf = more, .len = sizeof(more) };
  err = YAWT_q_con_send_stream(srv, sid2, &iov2, 1, 0);
  _expect(err == YAWT_Q_OK, "server second send_stream failed: %s", YAWT_err_str(err));

  _pump(5.0, _pred_client_closing);
  _expect(_pred_client_closing(), "client did not close on the reset gap overrun");
  if (g_pair.con) {
    _expect(g_pair.con->close_code == YAWT_Q_ERR_FLOW_CONTROL_ERROR,
            "close code 0x%llx, expected FLOW_CONTROL_ERROR (0x%llx)",
            (unsigned long long)g_pair.con->close_code,
            (unsigned long long)YAWT_Q_ERR_FLOW_CONTROL_ERROR);
  }

  _case_end();
}

/* ------------------------------------------------------------------ */
/* Case 6: reset_stream allocates metadata lazily, like send_stream.  */
/* ------------------------------------------------------------------ */

static int _pred_server_reset_zero(void) {
  YAWT_Q_Stream_t *m = _stream(g_pair.srv_con, g_want_stream);
  return m && (m->state & YAWT_Q_STREAM_RESET_RECEIVED) && m->rx_final_size == 0;
}

static void _run_lazy_reset_case(void) {
  _start("reset_stream allocates metadata lazily");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *cli = g_pair.con;
  uint64_t sid = YAWT_q_con_next_stream_id(cli, true);
  g_want_stream = sid;
  _expect(YAWT_q_con_get_stream_userdata(cli, sid) == NULL,
          "next_stream_id preallocated stream %lu", (unsigned long long)sid);

  YAWT_Err_t err = YAWT_q_con_reset_stream(cli, sid, 7);
  _expect(err == YAWT_Q_OK, "reset_stream(%lu) on an unused local stream failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  YAWT_Q_Stream_t *m = _stream(cli, sid);
  _expect(m != NULL, "reset_stream did not allocate stream %lu", (unsigned long long)sid);
  if (m) {
    _expect(m->state & YAWT_Q_STREAM_RESET_SENT,
            "stream %lu did not enter RESET_SENT", (unsigned long long)sid);
    _expect(m->tx_sent_offset == 0,
            "reset stream sent offset is %lu, expected 0",
            (unsigned long long)m->tx_sent_offset);
    _expect(m->tx_next_offset == 0,
            "reset stream next offset is %lu, expected 0",
            (unsigned long long)m->tx_next_offset);
  }

  _pump(5.0, _pred_server_reset_zero);
  _expect(_pred_server_reset_zero(),
          "server did not receive final size 0 for stream %lu", (unsigned long long)sid);

  _case_end();
}

/* ------------------------------------------------------------------ */
/* Case 7: data after STOP_SENDING still counts toward flow control.  */
/* ------------------------------------------------------------------ */

static int _pred_client_next_100(void) {
  YAWT_Q_Stream_t *m = _stream(g_pair.con, g_want_stream);
  return m && m->rx_next_offset == 100;
}

static int _pred_client_highest_150(void) {
  YAWT_Q_Stream_t *m = _stream(g_pair.con, g_want_stream);
  return m && m->rx_highest_offset == 150;
}

static void _run_stop_sending_fc_case(void) {
  _start("data after STOP_SENDING counts toward flow control");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *cli = g_pair.con;
  YAWT_Q_Context_t *srv = g_pair.srv_con;
  uint64_t sid = YAWT_Q_S_BIDI + 8 * 4;   /* 33 */
  g_want_stream = sid;

  uint8_t first[100];
  memset(first, 0x11, sizeof(first));
  YAWT_Q_IoVec_t iov1 = { .buf = first, .len = sizeof(first) };
  YAWT_Err_t err = YAWT_q_con_send_stream(srv, sid, &iov1, 1, 0);
  _expect(err == YAWT_Q_OK, "server first send_stream failed: %s", YAWT_err_str(err));

  _pump(5.0, _pred_client_next_100);
  _expect(_pred_client_next_100(), "client did not deliver the first 100 bytes");

  /* Stop the RX half, then queue more data on the server before the
   * STOP_SENDING packet is sent. The data still has to count. */
  err = YAWT_q_con_stop_sending(cli, sid, 0);
  _expect(err == YAWT_Q_OK, "client stop_sending failed: %s", YAWT_err_str(err));

  uint8_t second[50];
  memset(second, 0x22, sizeof(second));
  YAWT_Q_IoVec_t iov2 = { .buf = second, .len = sizeof(second) };
  err = YAWT_q_con_send_stream(srv, sid, &iov2, 1, 0);
  _expect(err == YAWT_Q_OK, "server second send_stream failed: %s", YAWT_err_str(err));

  _pump(5.0, _pred_client_highest_150);
  _expect(_pred_client_highest_150(), "client did not meter the post-STOP data");
  YAWT_Q_Stream_t *m = _stream(cli, sid);
  if (m) {
    _expect(m->rx_next_offset == 100,
            "delivered %lu bytes after STOP_SENDING; expected the 50-byte tail to be discarded",
            (unsigned long long)m->rx_next_offset);
    _expect(m->rx_highest_offset == 150,
            "highest offset is %lu, expected 150",
            (unsigned long long)m->rx_highest_offset);
  }
  _expect(cli->stats.fc_rx_bytes == 150,
          "connection hard meter is %lu, expected 150",
          (unsigned long long)cli->stats.fc_rx_bytes);

  _case_end();
}

static void _run_send_only_rx_limit_case(void) {
  _start("set_stream_rx_limit is a no-op on a send-only stream");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *cli = g_pair.con;
  uint64_t sid = YAWT_Q_C_UNI + 4;   /* client-initiated uni stream, index 1 */
  cli->peer_fc.max_streams_uni = 100;

  YAWT_Err_t err = YAWT_q_con_send_stream(cli, sid, NULL, 0, 0);
  _expect(err == YAWT_Q_OK, "client send_stream on uni %lu failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  YAWT_Q_Stream_t *m = _stream(cli, sid);
  _expect(m != NULL, "client uni stream %lu has no metadata", (unsigned long long)sid);
  if (!m) { _case_end(); return; }
  _expect(m->fc.rx_max_data == 0,
          "send-only stream initialized with rx_max_data %lu",
          (unsigned long long)m->fc.rx_max_data);

  /* RFC 9000 §19.10: MAX_STREAM_DATA for a send-only stream is a connection
   * error at the peer, so the setter must refuse it. */
  YAWT_q_con_set_stream_rx_limit(cli, sid, 65536);
  _expect(m->fc.rx_max_data == 0,
          "set_stream_rx_limit raised a send-only stream to %lu",
          (unsigned long long)m->fc.rx_max_data);

  _case_end();
}

int main(void) {
  YAWT_Q_SecurityPolicy_t pol = *YAWT_q_security_get();
  _expect(pol.stream_close_grace_ms == 10000,
          "default stream_close_grace_ms is %llu, expected 10000",
          (unsigned long long)pol.stream_close_grace_ms);
  pol.fc_threshold_percent = 75;
  pol.fc_auto_increase_factor = 2;
  YAWT_q_security_set(&pol);

  if (!_make_cert()) return 77;
  gnutls_global_init();

  _run_peer_close_case();
  _run_reset_credit_case();
  _run_limit_case();
  _run_reset_conn_limit_case();
  _run_reset_hard_meter_case();
  _run_lazy_reset_case();
  _run_stop_sending_fc_case();
  _run_send_only_rx_limit_case();

  gnutls_global_deinit();
  if (g_failures) {
    printf("%d check(s) failed across %d cases\n", g_failures, g_cases);
    return 1;
  }
  printf("stream lifecycle: %d cases passed\n", g_cases);
  return 0;
}

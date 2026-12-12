/*
 * Stream lifecycle over a real UDP handshake: lazy allocation, peer
 * auto-creation, MAX_STREAMS, reset final-size credit, tombstones/reaping,
 * and the stream-limit close path. Its own ctest because it speaks real QUIC
 * over UDP loopback and shells out to openssl for a short-lived certificate.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gnutls/gnutls.h>

#include "quic.h"
#include "err.h"
#include "quic_connection.h"
#include "quic_view.h"
#include "net_util.h"
#include "security.h"
#include "udp_harness.h"

#define BIG (1ULL << 20)

typedef struct {
  TestUdpPair *udp;
  unsigned client_close_events;
  uint64_t client_closed_ids[16];
  int reset_seen;
  uint64_t reset_id;
  uint64_t cli_delivered;        /* client EVT_STREAM bytes */
  uint64_t cli_fin_events;       /* client EVT_STREAM events with fin set */
  uint64_t cli_zero_fin_events;  /* of those, the zero-length ones */
  uint64_t cli_delivered_at_fin; /* cli_delivered snapshot at the last fin */
} Pair_t;

static TestCert g_cert;
static TestUdp g_udp;
static Pair_t g_pair;
static int g_failures;
static int g_cases;
static const char *g_case = "?";
static uint64_t g_advertise_max_data;   /* 0 = default */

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

static void _observe(TestUdpPair *udp, YAWT_Q_Context_t *con, bool is_client,
                     YAWT_Q_EventType_t evt, YAWT_Q_EventParam_t param) {
  (void)con;
  Pair_t *p = udp->user;
  if (!p) return;

  switch (evt) {
    case YAWT_Q_EVT_STREAM: {
      const YAWT_Q_Frame_Stream_t *f = param.P_EVT_STREAM.frame;
      if (!is_client || !f) break;
      p->cli_delivered += f->data_len;
      if (f->fin) {
        p->cli_fin_events++;
        p->cli_delivered_at_fin = p->cli_delivered;
        if (f->data_len == 0) p->cli_zero_fin_events++;
      }
      break;
    }

    case YAWT_Q_EVT_STREAM_CLOSE: {
      uint64_t id = param.P_EVT_STREAM_CLOSE.stream_id;
      if (is_client && p->client_close_events < 16) {
        p->client_closed_ids[p->client_close_events] = id;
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

    default:
      break;
  }
}

static void _pump(double seconds, int (*pred)(void)) {
  test_udp_pump(&g_udp, seconds, pred);
}

static int _pred_all_connected(void) {
  return test_udp_all_connected(&g_udp);
}

static int _client_closed(uint64_t id) {
  for (unsigned i = 0; i < g_pair.client_close_events && i < 16; i++) {
    if (g_pair.client_closed_ids[i] == id) return 1;
  }
  return 0;
}

static bool _stream_view(const YAWT_Q_Context_t *con, uint64_t id,
                         TestStreamView *out) {
  return test_stream_view(con, id, out);
}

static void _set_peer_max_data(YAWT_Q_Context_t *con, uint64_t max) {
  TestConView view;
  test_con_view(con, &view);
  view.peer_fc.max_data = max;
  test_set_peer_fc(con, &view.peer_fc);
}

static void _set_peer_max_streams_uni(YAWT_Q_Context_t *con, uint64_t max) {
  TestConView view;
  test_con_view(con, &view);
  view.peer_fc.max_streams_uni = max;
  test_set_peer_fc(con, &view.peer_fc);
}

static void _begin(const char *label) {
  g_cases++;
  g_case = label;
  test_udp_reset(&g_udp);
  memset(&g_pair, 0, sizeof(g_pair));
}

static void _case_end(void) {
  test_udp_reset(&g_udp);
  g_pair.udp = NULL;
}

static void _start(const char *label) {
  _begin(label);

  TestUdpServer *srv = test_udp_server_add(&g_udp);
  if (!srv) {
    _report("%s", test_udp_error(&g_udp));
    _case_end();
    return;
  }

  YAWT_Q_FlowControl_t fc = *YAWT_q_security_get_default_fc();
  const YAWT_Q_FlowControl_t *fcp = NULL;
  if (g_advertise_max_data) {
    fc.max_data = g_advertise_max_data;
    fcp = &fc;
  }

  TestUdpPair *udp = test_udp_pair_add(&g_udp, srv, fcp);
  if (!udp) {
    _report("%s", test_udp_error(&g_udp));
    _case_end();
    return;
  }
  g_pair.udp = udp;
  udp->user = &g_pair;
  udp->observe = _observe;

  _pump(5.0, _pred_all_connected);
  if (!_pred_all_connected()) _report("handshake did not complete");
}

/* ------------------------------------------------------------------ */
/* Case 1: peer auto-create through the high ID, close, MAX_STREAMS,   */
/* tombstone, reap.                                                     */
/* ------------------------------------------------------------------ */

static uint64_t g_want_stream;
static int _pred_stream_fin(void) {
  TestStreamView m;
  return _stream_view(g_pair.udp->con, g_want_stream, &m) &&
         (m.state_flags & YAWT_Q_STREAM_FIN_RECEIVED);
}

static int _pred_stream_closed(void) {
  TestStreamView m;
  return _stream_view(g_pair.udp->con, g_want_stream, &m) && m.close_time >= 0.0;
}

static void _run_peer_close_case(void) {
  _start("peer auto-create, close grants MAX_STREAMS, reap is memory only");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *srv = g_pair.udp->srv_con;
  YAWT_Q_Context_t *cli = g_pair.udp->con;
  TestConView cli_view;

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
  TestConView srv_view;
  test_con_view(srv, &srv_view);
  _expect(srv_view.next_local_stream_id_bidi == YAWT_Q_S_BIDI + 4 * 4,
          "server stream counter is %lu, expected %lu",
          (unsigned long long)srv_view.next_local_stream_id_bidi,
          (unsigned long long)(YAWT_Q_S_BIDI + 4 * 4));

  _pump(5.0, _pred_stream_fin);
  _expect(_pred_stream_fin(), "client never received FIN on stream %lu", (unsigned long long)sid);

  TestStreamView m;
  bool has_m = _stream_view(cli, sid, &m);
  _expect(has_m, "client did not create stream %lu", (unsigned long long)sid);
  if (has_m) {
    _expect(m.rx_next_offset == 1, "stream %lu delivered %lu bytes, expected 1",
            (unsigned long long)sid, (unsigned long long)m.rx_next_offset);
    _expect(m.rx_final_size == 1, "stream %lu final size %lu, expected 1",
            (unsigned long long)sid, (unsigned long long)m.rx_final_size);
  }
  /* RFC 9000 §2.1: naming stream 13 opens the lower server-bidi streams too.
   * The receiver materializes the whole range, so the watermark is exact. */
  test_con_view(cli, &cli_view);
  _expect(cli_view.peer_opened_bidi == 4,
          "client peer watermark is %lu, expected 4",
          (unsigned long long)cli_view.peer_opened_bidi);
  for (uint64_t lower = YAWT_Q_S_BIDI; lower < sid; lower += 4) {
    TestStreamView lower_m;
    bool has_lower = _stream_view(cli, lower, &lower_m);
    _expect(has_lower, "client did not materialize lower stream %lu",
            (unsigned long long)lower);
    if (has_lower) {
      _expect(lower_m.rx_next_offset == 0 && lower_m.rx_highest_offset == 0,
              "implicit stream %lu has data (next=%lu highest=%lu)",
              (unsigned long long)lower,
              (unsigned long long)lower_m.rx_next_offset,
              (unsigned long long)lower_m.rx_highest_offset);
      _expect(lower_m.close_time < 0.0, "implicit stream %lu is already closed",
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
  test_con_view(cli, &cli_view);
  _expect(cli_view.local_fc.max_streams_bidi == max_before + 1,
          "local MAX_STREAMS(bidi) is %lu, expected %lu",
          (unsigned long long)cli_view.local_fc.max_streams_bidi,
          (unsigned long long)(max_before + 1));
  _expect(cli_view.rx_closed_final_size_sum == 1,
          "closed-stream credit is %lu, expected final size 1",
          (unsigned long long)cli_view.rx_closed_final_size_sum);

  /* The MAX_STREAMS frame must reach the peer at close, not at reap. */
  _pump(2.0, NULL);
  test_con_view(g_pair.udp->srv_con, &srv_view);
  _expect(g_pair.udp->srv_con && srv_view.peer_fc.max_streams_bidi == max_before + 1,
          "server saw MAX_STREAMS(bidi) = %lu, expected %lu",
          (unsigned long long)srv_view.peer_fc.max_streams_bidi,
          (unsigned long long)(max_before + 1));

  /* Still a tombstone. With the default 10s policy grace and an 11s age, a
   * 6s RTT keeps it for the 2*RTT floor; once the RTT sample is gone, the
   * policy grace applies and it reaps. Reaping must not move connection
   * credit. */
  bool has_closed = _stream_view(cli, sid, &m);
  _expect(has_closed, "closed stream %lu was reaped before the grace period",
          (unsigned long long)sid);
  if (has_closed) {
    test_set_stream_close_time(cli, sid, test_now() - 11.0);
    test_set_smoothed_rtt(cli, 6.0);
    YAWT_q_con_maintain(test_now());
    _expect(YAWT_q_con_get_stream_userdata(cli, sid) != NULL,
            "stream %lu was reaped before 2*RTT", (unsigned long long)sid);
    test_set_smoothed_rtt(cli, 0.0);
    YAWT_q_con_maintain(test_now());
    _expect(YAWT_q_con_get_stream_userdata(cli, sid) == NULL,
            "stream %lu was not reaped after the grace period", (unsigned long long)sid);
    test_con_view(cli, &cli_view);
    _expect(cli_view.rx_closed_final_size_sum == 1,
            "reaping changed closed-stream credit to %lu",
            (unsigned long long)cli_view.rx_closed_final_size_sum);
    _expect(cli_view.peer_opened_bidi == 4,
            "reaping changed the peer watermark to %lu",
            (unsigned long long)cli_view.peer_opened_bidi);
  }

  _case_end();
}

/* ------------------------------------------------------------------ */
/* Case 2: RESET_STREAM final size is the credit consumed, even when   */
/* most of the data never arrived.                                     */
/* ------------------------------------------------------------------ */

static uint64_t g_reset_bytes;
static int _pred_sent(void) {
  TestStreamView m;
  return _stream_view(g_pair.udp->srv_con, g_want_stream, &m) &&
         m.tx_sent_offset == g_reset_bytes;
}

static int _pred_reset_seen(void) {
  return g_pair.reset_seen;
}

static void _run_reset_credit_case(void) {
  _start("RESET_STREAM final size is the connection credit consumed");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *srv = g_pair.udp->srv_con;
  YAWT_Q_Context_t *cli = g_pair.udp->con;
  uint64_t sid = YAWT_Q_S_BIDI + 4 * 4;   /* 17 */
  g_want_stream = sid;
  g_reset_bytes = 1500;

  uint8_t payload[1500];
  memset(payload, 0x33, sizeof(payload));
  YAWT_Q_IoVec_t iov = { .buf = payload, .len = sizeof(payload) };
  /* Drop the first data packet. The 216-byte tail still arrives at offset 1284
   * and is buffered behind the gap, so delivered stays 0 while the final size
   * is 1500. */
  g_pair.udp->drop_large_tx = 1;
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

  TestStreamView m;
  bool has_m = _stream_view(cli, sid, &m);
  _expect(has_m, "client did not create reset stream %lu", (unsigned long long)sid);
  if (has_m) {
    _expect(m.rx_final_size == g_reset_bytes,
            "RX final size is %lu, expected %lu",
            (unsigned long long)m.rx_final_size, (unsigned long long)g_reset_bytes);
  }

  /* Finish our send half so the stream can close. */
  err = YAWT_q_con_send_stream(cli, sid, NULL, 0, 1);
  _expect(err == YAWT_Q_OK, "client FIN on stream %lu failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  _pump(5.0, _pred_stream_closed);
  _expect(_pred_stream_closed(), "reset stream %lu never closed", (unsigned long long)sid);
  if (has_m && _stream_view(cli, sid, &m)) {
    _expect(m.rx_final_size == g_reset_bytes,
            "closed stream final size %lu, expected %lu",
            (unsigned long long)m.rx_final_size, (unsigned long long)g_reset_bytes);
    _expect(m.rx_next_offset == 0,
            "delivered %lu bytes; the large data packet was supposed to be dropped",
            (unsigned long long)m.rx_next_offset);
    _expect(m.rx_highest_offset == g_reset_bytes,
            "highest received offset %lu, expected the buffered tail to reach %lu",
            (unsigned long long)m.rx_highest_offset, (unsigned long long)g_reset_bytes);
  }
  TestConView cli_view;
  test_con_view(cli, &cli_view);
  _expect(cli_view.rx_closed_final_size_sum == g_reset_bytes,
          "closed-stream credit %lu, expected final size %lu",
          (unsigned long long)cli_view.rx_closed_final_size_sum,
          (unsigned long long)g_reset_bytes);

  _case_end();
}

/* ------------------------------------------------------------------ */
/* Case 3: a peer stream past our advertised limit is rejected with    */
/* STREAM_LIMIT_ERROR; no metadata is allocated for it.                */
/* ------------------------------------------------------------------ */

static int _pred_client_closing(void) {
  if (!g_pair.udp->con) return 0;
  TestConView view;
  test_con_view(g_pair.udp->con, &view);
  return (view.state_flags & YAWT_Q_STATE_SELF_CLOSE_CLOSING) != 0;
}

static void _run_limit_case(void) {
  _start("peer stream past MAX_STREAMS closes with STREAM_LIMIT_ERROR");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *cli = g_pair.udp->con;
  YAWT_Q_Context_t *srv = g_pair.udp->srv_con;
  /* Simulate a peer that ignores the advertised limit: lower the client's
   * live limit so server-bidi index 3 is out of budget. */
  test_set_local_max_streams_bidi(cli, 1);

  const uint8_t payload[] = "x";
  YAWT_Q_IoVec_t iov = { .buf = payload, .len = 1 };
  /* Server-initiated bidi stream index 3: (13 >> 2) = 3 >= 1. */
  uint64_t sid = YAWT_Q_S_BIDI + 3 * 4;
  g_want_stream = sid;
  YAWT_Err_t err = YAWT_q_con_send_stream(srv, sid, &iov, 1, 1);
  _expect(err == YAWT_Q_OK, "server send_stream failed: %s", YAWT_err_str(err));

  _pump(2.0, _pred_client_closing);
  _expect(_pred_client_closing(), "client did not close on an over-limit peer stream");
  if (g_pair.udp->con) {
    TestConView view;
    test_con_view(g_pair.udp->con, &view);
    _expect(view.close_code == YAWT_Q_ERR_STREAM_LIMIT_ERROR,
            "close code 0x%llx, expected STREAM_LIMIT_ERROR (0x%llx)",
            (unsigned long long)view.close_code,
            (unsigned long long)YAWT_Q_ERR_STREAM_LIMIT_ERROR);
    _expect(YAWT_q_con_get_stream_userdata(g_pair.udp->con, sid) == NULL,
            "client allocated over-limit stream %lu", (unsigned long long)sid);
    _expect(view.peer_opened_bidi == 0,
            "client advanced the peer watermark to %lu",
            (unsigned long long)view.peer_opened_bidi);
    _expect(view.local_fc.max_streams_bidi == 1,
            "client changed its advertised limit to %lu",
            (unsigned long long)view.local_fc.max_streams_bidi);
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

  YAWT_Q_Context_t *srv = g_pair.udp->srv_con;
  YAWT_Q_Context_t *cli = g_pair.udp->con;
  uint64_t sid = YAWT_Q_S_BIDI + 5 * 4;   /* 21 */
  g_want_stream = sid;

  /* The peer ignores the advertised 100-byte connection window. */
  _set_peer_max_data(srv, BIG);

  uint8_t payload[1000];
  memset(payload, 0x44, sizeof(payload));
  YAWT_Q_IoVec_t iov = { .buf = payload, .len = sizeof(payload) };
  /* Drop the only data packet: the receiver must see final size 1000 with no
   * bytes consumed on the stream. */
  g_pair.udp->drop_large_tx = 1;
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
  if (g_pair.udp->con) {
    TestConView view;
    test_con_view(g_pair.udp->con, &view);
    _expect(view.close_code == YAWT_Q_ERR_FLOW_CONTROL_ERROR,
            "close code 0x%llx, expected FLOW_CONTROL_ERROR (0x%llx)",
            (unsigned long long)view.close_code,
            (unsigned long long)YAWT_Q_ERR_FLOW_CONTROL_ERROR);
    TestStreamView m;
    bool has_m = _stream_view(g_pair.udp->con, sid, &m);
    _expect(has_m && m.rx_highest_offset == 0,
            "stream meter moved (%lu bytes); the data packet was not dropped",
            has_m ? (unsigned long long)m.rx_highest_offset : 0);
    _expect(has_m && m.rx_max_data > g_reset_bytes,
            "stream limit %lu did not allow the final size %lu: wrong check fired",
            has_m ? (unsigned long long)m.rx_max_data : 0,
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

  YAWT_Q_Context_t *srv = g_pair.udp->srv_con;
  YAWT_Q_Context_t *cli = g_pair.udp->con;
  uint64_t sid = YAWT_Q_S_BIDI + 6 * 4;   /* 25 */
  g_want_stream = sid;
  g_reset_bytes = 1000;

  uint8_t payload[1000];
  memset(payload, 0x55, sizeof(payload));
  YAWT_Q_IoVec_t iov = { .buf = payload, .len = sizeof(payload) };

  /* Drop the only data packet, so the receiver sees final size 1000 with
   * rx_highest_offset still 0. */
  g_pair.udp->drop_large_tx = 1;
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

  TestStreamView m;
  bool has_m = _stream_view(cli, sid, &m);
  _expect(has_m, "client did not create reset stream %lu", (unsigned long long)sid);
  if (has_m) {
    _expect(m.state_flags & YAWT_Q_STREAM_RESET_RECEIVED,
            "stream %lu did not enter RESET_RECEIVED", (unsigned long long)sid);
    _expect(m.rx_final_size == g_reset_bytes,
            "RX final size is %lu, expected %lu",
            (unsigned long long)m.rx_final_size, (unsigned long long)g_reset_bytes);
    _expect(m.rx_highest_offset == g_reset_bytes,
            "RX FC meter is %lu, expected final size %lu",
            (unsigned long long)m.rx_highest_offset, (unsigned long long)g_reset_bytes);
    _expect(m.rx_next_offset == 0,
            "delivered %lu bytes; the data packet was dropped",
            (unsigned long long)m.rx_next_offset);

    /* RX limit updates are frozen after reset. */
    uint64_t limit = m.rx_max_data;
    YAWT_q_con_set_stream_rx_limit(cli, sid, limit + 100000);
    _stream_view(cli, sid, &m);
    _expect(m.rx_max_data == limit,
            "set_stream_rx_limit moved the reset stream limit from %lu to %lu",
            (unsigned long long)limit, (unsigned long long)m.rx_max_data);
  }
  TestConView cli_view;
  test_con_view(cli, &cli_view);
  _expect(cli_view.fc_rx_bytes == g_reset_bytes,
          "connection hard meter is %lu, expected final size %lu",
          (unsigned long long)cli_view.fc_rx_bytes,
          (unsigned long long)g_reset_bytes);

  /* Bypass the server's own send window and push the client past MAX_DATA.
   * The reset already consumed 1000, so 1100 more must close. */
  _set_peer_max_data(srv, BIG);
  uint64_t sid2 = YAWT_Q_S_BIDI + 7 * 4;   /* 29 */
  uint8_t more[1100];
  memset(more, 0x66, sizeof(more));
  YAWT_Q_IoVec_t iov2 = { .buf = more, .len = sizeof(more) };
  err = YAWT_q_con_send_stream(srv, sid2, &iov2, 1, 0);
  _expect(err == YAWT_Q_OK, "server second send_stream failed: %s", YAWT_err_str(err));

  _pump(5.0, _pred_client_closing);
  _expect(_pred_client_closing(), "client did not close on the reset gap overrun");
  if (g_pair.udp->con) {
    test_con_view(g_pair.udp->con, &cli_view);
    _expect(cli_view.close_code == YAWT_Q_ERR_FLOW_CONTROL_ERROR,
            "close code 0x%llx, expected FLOW_CONTROL_ERROR (0x%llx)",
            (unsigned long long)cli_view.close_code,
            (unsigned long long)YAWT_Q_ERR_FLOW_CONTROL_ERROR);
  }

  _case_end();
}

/* ------------------------------------------------------------------ */
/* Case 6: reset_stream allocates metadata lazily, like send_stream.  */
/* ------------------------------------------------------------------ */

static int _pred_server_reset_zero(void) {
  TestStreamView m;
  return _stream_view(g_pair.udp->srv_con, g_want_stream, &m) &&
         (m.state_flags & YAWT_Q_STREAM_RESET_RECEIVED) && m.rx_final_size == 0;
}

static void _run_lazy_reset_case(void) {
  _start("reset_stream allocates metadata lazily");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *cli = g_pair.udp->con;
  uint64_t sid = YAWT_q_con_next_stream_id(cli, true);
  g_want_stream = sid;
  _expect(YAWT_q_con_get_stream_userdata(cli, sid) == NULL,
          "next_stream_id preallocated stream %lu", (unsigned long long)sid);

  YAWT_Err_t err = YAWT_q_con_reset_stream(cli, sid, 7);
  _expect(err == YAWT_Q_OK, "reset_stream(%lu) on an unused local stream failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  TestStreamView m;
  bool has_m = _stream_view(cli, sid, &m);
  _expect(has_m, "reset_stream did not allocate stream %lu", (unsigned long long)sid);
  if (has_m) {
    _expect(m.state_flags & YAWT_Q_STREAM_RESET_SENT,
            "stream %lu did not enter RESET_SENT", (unsigned long long)sid);
    _expect(m.tx_sent_offset == 0,
            "reset stream sent offset is %lu, expected 0",
            (unsigned long long)m.tx_sent_offset);
    _expect(m.tx_next_offset == 0,
            "reset stream next offset is %lu, expected 0",
            (unsigned long long)m.tx_next_offset);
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
  TestStreamView m;
  return _stream_view(g_pair.udp->con, g_want_stream, &m) && m.rx_next_offset == 100;
}

static int _pred_client_highest_150(void) {
  TestStreamView m;
  return _stream_view(g_pair.udp->con, g_want_stream, &m) && m.rx_highest_offset == 150;
}

static void _run_stop_sending_fc_case(void) {
  _start("data after STOP_SENDING counts toward flow control");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *cli = g_pair.udp->con;
  YAWT_Q_Context_t *srv = g_pair.udp->srv_con;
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
  TestStreamView m;
  if (_stream_view(cli, sid, &m)) {
    _expect(m.rx_next_offset == 100,
            "delivered %lu bytes after STOP_SENDING; expected the 50-byte tail to be discarded",
            (unsigned long long)m.rx_next_offset);
    _expect(m.rx_highest_offset == 150,
            "highest offset is %lu, expected 150",
            (unsigned long long)m.rx_highest_offset);
  }
  TestConView cli_view;
  test_con_view(cli, &cli_view);
  _expect(cli_view.fc_rx_bytes == 150,
          "connection hard meter is %lu, expected 150",
          (unsigned long long)cli_view.fc_rx_bytes);

  _case_end();
}

static void _run_send_only_rx_limit_case(void) {
  _start("set_stream_rx_limit is a no-op on a send-only stream");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *cli = g_pair.udp->con;
  uint64_t sid = YAWT_Q_C_UNI + 4;   /* client-initiated uni stream, index 1 */
  _set_peer_max_streams_uni(cli, 100);

  YAWT_Err_t err = YAWT_q_con_send_stream(cli, sid, NULL, 0, 0);
  _expect(err == YAWT_Q_OK, "client send_stream on uni %lu failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));

  TestStreamView m;
  bool has_m = _stream_view(cli, sid, &m);
  _expect(has_m, "client uni stream %lu has no metadata", (unsigned long long)sid);
  if (!has_m) { _case_end(); return; }
  _expect(m.rx_max_data == 0,
          "send-only stream initialized with rx_max_data %lu",
          (unsigned long long)m.rx_max_data);

  /* RFC 9000 §19.10: MAX_STREAM_DATA for a send-only stream is a connection
   * error at the peer, so the setter must refuse it. */
  YAWT_q_con_set_stream_rx_limit(cli, sid, 65536);
  _stream_view(cli, sid, &m);
  _expect(m.rx_max_data == 0,
          "set_stream_rx_limit raised a send-only stream to %lu",
          (unsigned long long)m.rx_max_data);

  _case_end();
}

/* ------------------------------------------------------------------ */
/* Cases 9-11: a separate empty FIN frame (RFC 9000 §19.8: zero-length */
/* STREAM at the final offset) is a terminal transition, not duplicate */
/* data. It must set FIN_RECEIVED and deliver a zero-length fin event  */
/* exactly once, after all preceding bytes.                             */
/* ------------------------------------------------------------------ */

static void _finish_client_half_expect_closed(uint64_t sid) {
  YAWT_Q_Context_t *cli = g_pair.udp->con;
  YAWT_Err_t err = YAWT_q_con_send_stream(cli, sid, NULL, 0, 1);
  _expect(err == YAWT_Q_OK, "client FIN on stream %lu failed: %s",
          (unsigned long long)sid, YAWT_err_str(err));
  _pump(5.0, _pred_stream_closed);
  _expect(_pred_stream_closed(), "stream %lu never closed", (unsigned long long)sid);
  _expect(_client_closed(sid), "client EVT_STREAM_CLOSE did not fire for stream %lu",
          (unsigned long long)sid);
}

static void _run_empty_fin_after_data_case(void) {
  _start("separate empty FIN after data completes the stream");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *srv = g_pair.udp->srv_con;
  YAWT_Q_Context_t *cli = g_pair.udp->con;
  uint64_t sid = YAWT_q_con_next_stream_id(srv, true);
  g_want_stream = sid;

  uint8_t payload[100];
  memset(payload, 0x5a, sizeof(payload));
  YAWT_Q_IoVec_t iov = { .buf = payload, .len = sizeof(payload) };
  YAWT_Err_t err = YAWT_q_con_send_stream(srv, sid, &iov, 1, 0);
  _expect(err == YAWT_Q_OK, "server send_stream(fin=0) failed: %s", YAWT_err_str(err));

  _pump(5.0, _pred_client_next_100);
  _expect(_pred_client_next_100(), "client did not deliver the first 100 bytes");
  _expect(g_pair.cli_fin_events == 0, "fin fired before the FIN frame was sent");

  err = YAWT_q_con_send_stream(srv, sid, NULL, 0, 1);
  _expect(err == YAWT_Q_OK, "server empty-FIN send_stream failed: %s", YAWT_err_str(err));

  _pump(5.0, _pred_stream_fin);
  _expect(_pred_stream_fin(),
          "client never entered FIN_RECEIVED on the empty FIN");
  _expect(g_pair.cli_fin_events == 1,
          "client saw %llu fin events, expected exactly 1",
          (unsigned long long)g_pair.cli_fin_events);
  _expect(g_pair.cli_zero_fin_events == 1,
          "client saw %llu zero-length fin events, expected 1",
          (unsigned long long)g_pair.cli_zero_fin_events);
  _expect(g_pair.cli_delivered == 100,
          "client delivered %llu bytes, expected 100",
          (unsigned long long)g_pair.cli_delivered);
  _expect(g_pair.cli_delivered_at_fin == 100,
          "fin event fired after %llu delivered bytes, expected all 100 first",
          (unsigned long long)g_pair.cli_delivered_at_fin);

  TestStreamView m;
  bool has_m = _stream_view(cli, sid, &m);
  _expect(has_m, "client did not create stream %lu", (unsigned long long)sid);
  if (has_m) {
    _expect(m.rx_next_offset == 100 && m.rx_final_size == 100,
            "stream %lu next=%lu final=%lu, expected 100/100",
            (unsigned long long)sid, (unsigned long long)m.rx_next_offset,
            (unsigned long long)m.rx_final_size);
  }

  _finish_client_half_expect_closed(sid);
  _case_end();
}

static void _run_empty_fin_empty_stream_case(void) {
  _start("empty FIN on an empty stream completes it");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *srv = g_pair.udp->srv_con;
  YAWT_Q_Context_t *cli = g_pair.udp->con;
  uint64_t sid = YAWT_q_con_next_stream_id(srv, true);
  g_want_stream = sid;

  YAWT_Err_t err = YAWT_q_con_send_stream(srv, sid, NULL, 0, 1);
  _expect(err == YAWT_Q_OK, "server empty-FIN send_stream failed: %s", YAWT_err_str(err));

  _pump(5.0, _pred_stream_fin);
  _expect(_pred_stream_fin(),
          "client never entered FIN_RECEIVED on the empty stream");
  _expect(g_pair.cli_fin_events == 1 && g_pair.cli_zero_fin_events == 1,
          "fin events=%llu zero-fin events=%llu, expected 1/1",
          (unsigned long long)g_pair.cli_fin_events,
          (unsigned long long)g_pair.cli_zero_fin_events);
  _expect(g_pair.cli_delivered == 0,
          "client delivered %llu bytes on an empty stream",
          (unsigned long long)g_pair.cli_delivered);

  TestStreamView m;
  bool has_m = _stream_view(cli, sid, &m);
  _expect(has_m, "client did not create stream %lu", (unsigned long long)sid);
  if (has_m) {
    _expect(m.rx_next_offset == 0 && m.rx_final_size == 0,
            "stream %lu next=%lu final=%lu, expected 0/0",
            (unsigned long long)sid, (unsigned long long)m.rx_next_offset,
            (unsigned long long)m.rx_final_size);
  }

  _finish_client_half_expect_closed(sid);
  _case_end();
}

static int _pred_client_highest_want(void) {
  TestStreamView m;
  return _stream_view(g_pair.udp->con, g_want_stream, &m) &&
         m.rx_highest_offset == g_reset_bytes;
}

static void _run_empty_fin_buffered_case(void) {
  _start("empty FIN buffered behind a gap drains after the retransmit");
  if (!_pred_all_connected()) { _case_end(); return; }

  YAWT_Q_Context_t *srv = g_pair.udp->srv_con;
  YAWT_Q_Context_t *cli = g_pair.udp->con;
  uint64_t sid = YAWT_q_con_next_stream_id(srv, true);
  g_want_stream = sid;
  g_reset_bytes = 1500;

  /* Hold the retransmit timer off while the gap is observed: pinned SRTT
   * makes the first packet's timeout ~4s, far beyond this phase. */
  test_set_smoothed_rtt(srv, 1.0);
  g_pair.udp->drop_large_tx = 1;

  uint8_t payload[1500];
  memset(payload, 0x77, sizeof(payload));
  YAWT_Q_IoVec_t iov = { .buf = payload, .len = sizeof(payload) };
  YAWT_Err_t err = YAWT_q_con_send_stream(srv, sid, &iov, 1, 0);
  _expect(err == YAWT_Q_OK, "server send_stream(fin=0) failed: %s", YAWT_err_str(err));

  _pump(5.0, _pred_client_highest_want);
  _expect(_pred_client_highest_want(),
          "tail never arrived behind the dropped first packet");

  err = YAWT_q_con_send_stream(srv, sid, NULL, 0, 1);
  _expect(err == YAWT_Q_OK, "server empty-FIN send_stream failed: %s", YAWT_err_str(err));

  /* Let the empty FIN arrive and buffer behind the gap. Still far inside
   * the pinned ~4s retransmit timeout, so nothing is delivered yet. */
  _pump(0.5, NULL);
  TestStreamView m;
  bool has_m = _stream_view(cli, sid, &m);
  _expect(has_m, "client did not create stream %lu", (unsigned long long)sid);
  if (has_m) {
    _expect(m.rx_next_offset == 0 && m.rx_final_size == 1500,
            "before the gap fills: next=%lu final=%lu, expected 0/1500 buffered",
            (unsigned long long)m.rx_next_offset,
            (unsigned long long)m.rx_final_size);
  }
  _expect(g_pair.cli_fin_events == 0,
          "fin event fired across the gap");

  /* Release the retransmit timer; the resent first packet fills the gap and
   * the drain must deliver the tail, then the buffered empty FIN. */
  test_set_smoothed_rtt(srv, 0.001);
  _pump(5.0, _pred_stream_fin);
  _expect(_pred_stream_fin(),
          "client never entered FIN_RECEIVED after the gap filled");
  _expect(g_pair.cli_fin_events == 1 && g_pair.cli_zero_fin_events == 1,
          "fin events=%llu zero-fin events=%llu, expected 1/1",
          (unsigned long long)g_pair.cli_fin_events,
          (unsigned long long)g_pair.cli_zero_fin_events);
  _expect(g_pair.cli_delivered == 1500 && g_pair.cli_delivered_at_fin == 1500,
          "delivered=%llu at_fin=%llu, expected 1500/1500",
          (unsigned long long)g_pair.cli_delivered,
          (unsigned long long)g_pair.cli_delivered_at_fin);

  _finish_client_half_expect_closed(sid);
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

  if (!test_net_make_cert("yawt_stream", &g_cert)) return 77;
  test_udp_init(&g_udp, &g_cert);
  gnutls_global_init();

  _run_peer_close_case();
  _run_reset_credit_case();
  _run_limit_case();
  _run_reset_conn_limit_case();
  _run_reset_hard_meter_case();
  _run_lazy_reset_case();
  _run_stop_sending_fc_case();
  _run_send_only_rx_limit_case();
  _run_empty_fin_after_data_case();
  _run_empty_fin_empty_stream_case();
  _run_empty_fin_buffered_case();

  test_udp_free(&g_udp);
  gnutls_global_deinit();
  test_net_cleanup_cert(&g_cert);
  if (g_failures) {
    printf("%d check(s) failed across %d cases\n", g_failures, g_cases);
    return 1;
  }
  printf("stream lifecycle: %d cases passed\n", g_cases);
  return 0;
}

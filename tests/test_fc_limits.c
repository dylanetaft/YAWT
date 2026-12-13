/*
 * Flow-control and counter accounting over a real UDP handshake.
 *
 * Covers limit enforcement, threshold growth, loss/reorder behavior, counter
 * purity, and multi-connection coexistence. Its own ctest because it speaks
 * real QUIC over UDP loopback and shells out to openssl for a short-lived
 * certificate.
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
#define PAYLOAD_MAX (1u << 20)  /* big enough for the renewal-spacing transfer */

#define FC_CAP      (16ULL * 1024)   /* stream credit cap for the renewal-spacing case */
#define FC_TRANSFER (512ULL * 1024)  /* 32x the cap: past 3*cap, where the old policy renewed per frame */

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

/* §4.5 flow-control counters sampled at EVT_CONNECTED. */
typedef struct {
  uint64_t fc_rx, fc_tx;
} Counters_t;

static Counters_t _counters(const YAWT_Q_Context_t *con) {
  TestConView view;
  test_con_view(con, &view);
  Counters_t c;
  c.fc_rx = view.fc_rx_bytes;
  c.fc_tx = view.fc_tx_bytes;
  return c;
}

/* One client (receiver) and the server connection paired with it (sender). */
typedef struct {
  TestUdpPair *udp;
  uint64_t expect_bytes;
  int split_writes;               /* sender: one con_send_stream per CHUNK, or one call for all */
  int override_limits;            /* sender: lie about peer limits to test receiver enforcement */
  uint64_t rx_stream_id;
  uint64_t srv_stream_id;         /* stream the server wrote on */
  Outcome_t out;
  Counters_t cli_at_conn;         /* counter snapshots at the validation seam */
  Counters_t srv_at_conn;
} Pair_t;

static TestCert g_cert;
static TestUdp g_udp;

static Pair_t g_pairs[MAX_PAIRS];
static int g_npairs;

static uint8_t g_payload[PAYLOAD_MAX];
static int g_failures;
static int g_cases;
static const char *g_case = "?";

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

static void _observe(TestUdpPair *udp, YAWT_Q_Context_t *con, bool is_client,
                     YAWT_Q_EventType_t evt, YAWT_Q_EventParam_t param) {
  Pair_t *p = udp->user;
  if (!p) return;

  switch (evt) {
    case YAWT_Q_EVT_CONNECTED:
      if (is_client) p->cli_at_conn = _counters(con);
      else p->srv_at_conn = _counters(con);
      break;

    case YAWT_Q_EVT_STREAM:
      /* EVT_STREAM is documented as gap-free delivery, so each frame must begin
       * exactly where the last one ended. A doubled offset on the wire shows up
       * here as a frame that is buffered forever instead: delivered stops
       * growing while rx_highest runs ahead of it. */
      if (!is_client) break;
      if (param.P_EVT_STREAM.frame->offset != p->out.delivered)
        p->out.offset_discontiguous++;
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

    default:
      break;
  }
}

/* ------------------------------------------------------------------ */
/* Pump wrapper: the socket loop lives in tests/support/udp_harness.c  */
/* ------------------------------------------------------------------ */

static void _pump(double deadline, int (*pred)(void)) {
  test_udp_pump(&g_udp, deadline - test_now(), pred);
}

static int _pred_all_connected(void) {
  return test_udp_all_connected(&g_udp);
}

/* Decided means every receiver closed on the overshoot, or everything it was
 * ever going to deliver has arrived. */
static int _pred_decided(void) {
  for (int i = 0; i < g_npairs; i++) {
    Pair_t *p = &g_pairs[i];
    if (!p->udp->con) continue;
    TestConView view;
    test_con_view(p->udp->con, &view);
    if (view.state_flags & (YAWT_Q_STATE_SELF_CLOSE_CLOSING |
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
  test_udp_reset(&g_udp);
  g_npairs = 0;
  memset(g_pairs, 0, sizeof(g_pairs));
  memset(g_payload, 0x5a, sizeof(g_payload));
}

static TestUdpServer *_srv_add(void) {
  TestUdpServer *srv = test_udp_server_add(&g_udp);
  if (!srv) _report("%s", test_udp_error(&g_udp));
  return srv;
}

/* Add a client receiver advertising conn_limit/stream_limit, talking to server
 * endpoint srv; the paired server connection will write expect_bytes once the
 * handshake is up. */
static Pair_t *_pair_add(TestUdpServer *srv, uint64_t conn_limit,
                         uint64_t stream_limit, uint64_t expect_bytes,
                         int split_writes) {
  if (g_npairs >= MAX_PAIRS) { _report("too many pairs"); return NULL; }

  YAWT_Q_FlowControl_t fc = *YAWT_q_security_get_default_fc();
  fc.max_data = conn_limit;
  fc.max_stream_data_bidi_remote = stream_limit;

  TestUdpPair *udp = test_udp_pair_add(&g_udp, srv, &fc);
  if (!udp) { _report("%s", test_udp_error(&g_udp)); return NULL; }

  Pair_t *p = &g_pairs[g_npairs++];
  memset(p, 0, sizeof(*p));
  p->udp = udp;
  p->expect_bytes = expect_bytes;
  p->split_writes = split_writes;
  p->override_limits = 1;
  udp->user = p;
  udp->observe = _observe;
  return p;
}

/* The receiver advertised tight limits in its transport parameters. Overstate
 * them so the sender's own §4.1 send gate cannot stop it: a receiver has to
 * survive a peer that ignores what it was told. */
static void _server_send(Pair_t *p) {
  YAWT_Q_Context_t *srv = p->udp->srv_con;
  if (!srv) { _report("no server connection for this client"); return; }
  if (p->override_limits) {
    YAWT_Q_FlowControl_t lie = *YAWT_q_security_get_default_fc();
    lie.max_data = BIG;
    lie.max_stream_data_bidi_local = BIG;
    lie.max_stream_data_bidi_remote = BIG;
    test_set_peer_fc(srv, &lie);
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
  if (!p->udp->con) return;
  TestConView cv;
  test_con_view(p->udp->con, &cv);
  out->closing = (cv.state_flags & YAWT_Q_STATE_SELF_CLOSE_CLOSING) != 0;
  out->close_code = cv.close_code;
  out->conn_limit = cv.local_fc.max_data;

  TestStreamView sv;
  if (test_stream_view(p->udp->con, p->rx_stream_id, &sv)) {
    out->stream_limit = sv.rx_max_data;
    out->rx_next = sv.rx_next_offset;
    out->rx_highest = sv.rx_highest_offset;
  }
}

static void _case_end(void) {
  test_udp_reset(&g_udp);
  g_npairs = 0;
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

/* One scenario: the client advertises these limits, the server writes
 * peer_send bytes, and the caller states the expected close/event behavior.
 * split_writes sends one chunk per call; override_limits makes the sender lie
 * about the peer window so receiver enforcement is what is under test. */
static void _run_case(const char *label, CaseCfg_t cfg) {
  int failures_before = g_failures;
  _case_begin(label);
  TestUdpServer *srv = _srv_add();
  if (!srv) { _case_end(); return; }

  Pair_t *p = _pair_add(srv, cfg.conn_limit, cfg.stream_limit, cfg.peer_send,
                        cfg.split_writes);
  if (!p || !p->udp->con) { _case_end(); return; }
  p->override_limits = cfg.override_limits;

  double t0 = test_now();
  _pump(t0 + 5.0, _pred_all_connected);
  if (!_pred_all_connected()) { _report("handshake did not complete"); _case_end(); return; }

  _server_send(p);
  _pump(t0 + 5.0, _pred_decided);

  Outcome_t snap;
  _snapshot(p, &snap);

  /* Keep the sockets turning so a queued CONNECTION_CLOSE actually reaches the peer. */
  _pump(test_now() + 0.5, NULL);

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
  if (!g_pairs[0].udp->con) return 0;
  TestConView view;
  test_con_view(g_pairs[0].udp->con, &view);
  return view.rx_reorder_items > 0;
}

/* The server's first bidi stream. Nothing has been delivered yet in the gap
 * phase, so the event path has not recorded a stream id to look up. */
static bool _server_stream(const Pair_t *p, TestStreamView *out) {
  if (!p->udp->con) return false;
  return test_stream_view(p->udp->con, YAWT_Q_S_BIDI, out);
}

/* Drop the first data packet. The 316-byte tail arrives at offset 1284 and
 * is buffered; delivered stays 0, so the limit must not move. The
 * retransmission (~0.5s) fills the gap, and only then may the window grow. */
static void _run_loss_case(void) {
  const char *label = "lost packet does not grow the window";
  int failures_before = g_failures;
  _case_begin(label);
  TestUdpServer *srv = _srv_add();
  if (!srv) { _case_end(); return; }

  Pair_t *p = _pair_add(srv, BIG, FC_LIMIT, NEAR, 1);
  if (!p || !p->udp->con) { _case_end(); return; }

  double t0 = test_now();
  _pump(t0 + 5.0, _pred_all_connected);
  if (!_pred_all_connected()) { _report("handshake did not complete"); _case_end(); return; }

  p->udp->drop_large_tx = 1;
  _server_send(p);

  /* Stay inside the retransmit timer so the observation is of the gap, not
   * of the recovery. */
  double rto = YAWT_q_con_get_maint_config()->retransmit_initial;
  _pump(test_now() + rto * 0.6, _pred_gap_buffered);

  TestStreamView m;
  bool has_m = _server_stream(p, &m);
  TestConView cv;
  test_con_view(p->udp->con, &cv);
  _expect(p->udp->con && !(cv.state_flags & YAWT_Q_STATE_SELF_CLOSE_CLOSING),
          "receiver closed during the gap (code 0x%llx)",
          (unsigned long long)cv.close_code);
  _expect(has_m, "tail frame never arrived: nothing was buffered");
  if (has_m) {
    _expect(p->out.delivered == 0, "delivered %llu during the gap; the drop missed the first packet",
            (unsigned long long)p->out.delivered);
    _expect(m.rx_next_offset == 0, "reassembly advanced to %llu during the gap",
            (unsigned long long)m.rx_next_offset);
    _expect(m.rx_highest_offset == NEAR,
            "highest offset is %llu, expected %llu: the tail did not extend the meter",
            (unsigned long long)m.rx_highest_offset, (unsigned long long)NEAR);
    _expect(m.rx_max_data == FC_LIMIT,
            "window grew to %llu from buffered data (highest %llu, delivered 0)",
            (unsigned long long)m.rx_max_data, (unsigned long long)m.rx_highest_offset);
    _expect(cv.rx_reorder_items == 1,
            "reorder buffer holds %zu frames, expected the one tail frame",
            cv.rx_reorder_items);
    _expect(cv.rx_ooo_stream_frames == 1,
            "receiver counted %llu out-of-order STREAM frames, expected 1",
            (unsigned long long)cv.rx_ooo_stream_frames);
    _expect(p->out.fc_events == 0, "flow-control fired %d event(s) for data that was only buffered",
            p->out.fc_events);
  }

  /* Let the retransmission through and wait for it to be delivered. */
  p->udp->drop_large_tx = 0;
  _pump(test_now() + rto + 1.5, _pred_decided);

  Outcome_t snap;
  _snapshot(p, &snap);
  _expect(!snap.closing, "receiver closed once the gap was filled (code 0x%llx)",
          (unsigned long long)snap.close_code);
  _expect(snap.delivered == NEAR, "delivered %llu of %llu after retransmission",
          (unsigned long long)snap.delivered, (unsigned long long)NEAR);
  test_con_view(p->udp->con, &cv);
  _expect(p->udp->con && cv.rx_reorder_bytes == 0,
          "reorder buffer still holds %zu bytes after the gap was filled",
          cv.rx_reorder_bytes);
  _expect(snap.stream_limit == FC_LIMIT * 2,
          "window is %llu after delivery, expected %llu",
          (unsigned long long)snap.stream_limit, (unsigned long long)(FC_LIMIT * 2));
  _expect(snap.fc_events >= 1, "delivery past the threshold fired no flow-control event");
  _expect(snap.conn_limit == BIG, "connection limit moved to %llu; growth is per delivered byte, and %llu is under the threshold",
          (unsigned long long)snap.conn_limit, (unsigned long long)NEAR);

  TestConView srv_view;
  test_con_view(p->udp->srv_con, &srv_view);
  _expect(srv_view.tx_retransmit_frames >= 1,
          "sender retransmitted %llu frames after the drop, expected at least 1",
          (unsigned long long)srv_view.tx_retransmit_frames);

  _pump(test_now() + 0.3, NULL);
  _case_end();
  if (g_failures == failures_before) printf("PASS [%s]\n", label);
}

/* ------------------------------------------------------------------ */
/* Packet reordering: a fresh PN below the high-water is accepted and  */
/* counted; the STREAM tail it carries waits in the reorder slab.      */
/* ------------------------------------------------------------------ */

static void _run_reorder_case(void) {
  const char *label = "reordered packets are counted and data still reassembles";
  int failures_before = g_failures;
  _case_begin(label);

  TestUdpServer *srv = _srv_add();
  if (!srv) { _case_end(); return; }

  Pair_t *p = _pair_add(srv, BIG, BIG, MULTIFRAME, 1);
  if (!p || !p->udp->con) { _case_end(); return; }

  double t0 = test_now();
  _pump(t0 + 5.0, _pred_all_connected);
  if (!_pred_all_connected()) { _report("handshake did not complete"); _case_end(); return; }

  /* Hold the first data packet. The next one overtakes it, so the receiver
   * sees a fresh PN below its high-water and buffers the stream tail. */
  p->udp->hold_large_tx = 1;
  _server_send(p);
  _pump(t0 + 10.0, _pred_decided);
  _pump(test_now() + 0.3, NULL);

  Outcome_t snap;
  _snapshot(p, &snap);
  TestConView cli_view, srv_view;
  test_con_view(p->udp->con, &cli_view);
  test_con_view(p->udp->srv_con, &srv_view);

  _expect(!snap.closing, "receiver closed during reordering (code 0x%llx)",
          (unsigned long long)snap.close_code);
  _expect(snap.delivered == MULTIFRAME, "delivered %llu of %llu bytes",
          (unsigned long long)snap.delivered, (unsigned long long)MULTIFRAME);
  _expect(cli_view.rx_ooo_pkts >= 1,
          "receiver counted %llu out-of-order packets, expected at least 1",
          (unsigned long long)cli_view.rx_ooo_pkts);
  _expect(cli_view.rx_ooo_stream_frames >= 1,
          "receiver counted %llu out-of-order STREAM frames, expected at least 1",
          (unsigned long long)cli_view.rx_ooo_stream_frames);
  _expect(srv_view.tx_retransmit_frames == 0,
          "sender retransmitted %llu frames; a reorder inside the window must not time out",
          (unsigned long long)srv_view.tx_retransmit_frames);

  _pump(test_now() + 0.3, NULL);
  _case_end();
  if (g_failures == failures_before) printf("PASS [%s]\n", label);
}

/* ------------------------------------------------------------------ */
/* Renewal spacing: past 3*cap the old policy raised the window on      */
/* every delivered frame instead of every cap/2 bytes.                  */
/* ------------------------------------------------------------------ */

static void _run_fc_renewal_spacing_case(void) {
  const char *label = "receive window renewals stay bounded past the cap";
  int failures_before = g_failures;
  _case_begin(label);

  YAWT_Q_SecurityPolicy_t saved = *YAWT_q_security_get();
  YAWT_Q_SecurityPolicy_t pol = saved;
  pol.max_stream_fc_rx_credit_bytes = FC_CAP;
  pol.max_conn_fc_rx_credit_bytes = FC_CAP;
  YAWT_q_security_set(&pol);

  TestUdpServer *srv = _srv_add();
  if (!srv) { YAWT_q_security_set(&saved); _case_end(); return; }

  /* The client asks for BIG but con_create clamps the advertised stream limit
   * to FC_CAP. The transfer is 32x that cap, so the old percentage-of-limit
   * test was permanently true and renewed once per 1284-byte frame. */
  Pair_t *p = _pair_add(srv, BIG, BIG, FC_TRANSFER, 1);
  if (!p || !p->udp->con) { YAWT_q_security_set(&saved); _case_end(); return; }

  double t0 = test_now();
  _pump(t0 + 5.0, _pred_all_connected);
  if (!_pred_all_connected()) {
    _report("handshake did not complete");
    YAWT_q_security_set(&saved);
    _case_end();
    return;
  }

  _server_send(p);
  _pump(t0 + 10.0, _pred_decided);
  /* Let the final renewals reach the sender before comparing the two sides. */
  _pump(test_now() + 0.3, NULL);

  Outcome_t snap;
  _snapshot(p, &snap);

  _expect(!snap.closing, "receiver closed with code 0x%llx",
          (unsigned long long)snap.close_code);
  _expect(snap.delivered == FC_TRANSFER, "delivered %llu of %llu bytes",
          (unsigned long long)snap.delivered, (unsigned long long)FC_TRANSFER);
  _expect(snap.fc_events >= 2,
          "receiver renewed its window %d time(s) for a %llu byte transfer",
          snap.fc_events, (unsigned long long)FC_TRANSFER);

  /* Correct spacing is cap/2 once cap-bound, so this transfer needs about
   * 2 * FC_TRANSFER / FC_CAP = 64 renewals per level, 128 for stream + conn.
   * Renewing per frame (the bug) needs roughly 2 * FC_TRANSFER / CHUNK = 800.
   * 256 leaves 2x headroom over the correct schedule and still fails the
   * per-frame behavior. */
  _expect(snap.fc_events <= 256,
          "receiver renewed its window %d times for a %llu byte transfer with a "
          "%llu byte credit cap: renewal is per frame again",
          snap.fc_events, (unsigned long long)FC_TRANSFER,
          (unsigned long long)FC_CAP);

  TestConView cli_view, srv_view;
  test_con_view(p->udp->con, &cli_view);
  test_con_view(p->udp->srv_con, &srv_view);

  _expect(cli_view.max_stream_data_tx >= 2,
          "receiver queued %llu MAX_STREAM_DATA updates, expected at least 2",
          (unsigned long long)cli_view.max_stream_data_tx);
  _expect(cli_view.max_stream_data_tx <= 128,
          "receiver queued %llu MAX_STREAM_DATA updates; renewal is per frame again",
          (unsigned long long)cli_view.max_stream_data_tx);
  _expect(srv_view.max_stream_data_rx == cli_view.max_stream_data_tx,
          "sender processed %llu MAX_STREAM_DATA frames, receiver queued %llu",
          (unsigned long long)srv_view.max_stream_data_rx,
          (unsigned long long)cli_view.max_stream_data_tx);

  _expect(cli_view.max_data_tx >= 2,
          "receiver queued %llu MAX_DATA updates, expected at least 2",
          (unsigned long long)cli_view.max_data_tx);
  _expect(cli_view.max_data_tx <= 128,
          "receiver queued %llu MAX_DATA updates; renewal is per frame again",
          (unsigned long long)cli_view.max_data_tx);
  _expect(srv_view.max_data_rx == cli_view.max_data_tx,
          "sender processed %llu MAX_DATA frames, receiver queued %llu",
          (unsigned long long)srv_view.max_data_rx,
          (unsigned long long)cli_view.max_data_tx);

  const YAWT_Q_ConnectionStats_t *live = YAWT_q_con_get_stats(p->udp->con);
  _expect(live && live->max_stream_data_tx == cli_view.max_stream_data_tx &&
                  live->cc.stream_cwnd == cli_view.stream_cwnd &&
                  live->smoothed_rtt == cli_view.smoothed_rtt,
          "get_stats does not expose the live connection counters");

  YAWT_q_security_set(&saved);
  _pump(test_now() + 0.3, NULL);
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
  TestUdpServer *srv = _srv_add();
  if (!srv) { _case_end(); return; }

  if (!_pair_add(srv, BIG, BIG, MULTIFRAME, 0) ||
      !_pair_add(srv, BIG, BIG, MULTIFRAME, 0)) { _case_end(); return; }
  if (!g_pairs[0].udp->con || !g_pairs[1].udp->con) { _case_end(); return; }

  double t0 = test_now();
  _pump(t0 + 5.0, _pred_all_connected);
  if (!_pred_all_connected()) {
    _report("handshakes did not complete: client odcid entries shadowed the server "
            "(connected: A=%d/%d B=%d/%d)",
            g_pairs[0].udp->connected, g_pairs[0].udp->srv_connected,
            g_pairs[1].udp->connected, g_pairs[1].udp->srv_connected);
    _case_end();
    return;
  }

  _expect(g_pairs[0].udp->srv_con != g_pairs[1].udp->srv_con,
          "both clients were served by the same server connection");

  _server_send(&g_pairs[0]);
  _server_send(&g_pairs[1]);
  _pump(t0 + 5.0, _pred_decided);

  _expect_full_delivery(&g_pairs[0], 'A');
  _expect_full_delivery(&g_pairs[1], 'B');

  _pump(test_now() + 0.3, NULL);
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
  TestUdpServer *srv_a = _srv_add();
  TestUdpServer *srv_b = _srv_add();
  if (!srv_a || !srv_b) { _case_end(); return; }

  if (!_pair_add(srv_a, BIG, BIG, MULTIFRAME, 0) ||
      !_pair_add(srv_b, BIG, BIG, MULTIFRAME, 0)) { _case_end(); return; }
  if (!g_pairs[0].udp->con || !g_pairs[1].udp->con) { _case_end(); return; }

  double t0 = test_now();
  _pump(t0 + 5.0, _pred_all_connected);
  if (!_pred_all_connected()) {
    _report("handshakes did not complete across two servers "
            "(connected: A=%d/%d B=%d/%d)",
            g_pairs[0].udp->connected, g_pairs[0].udp->srv_connected,
            g_pairs[1].udp->connected, g_pairs[1].udp->srv_connected);
    _case_end();
    return;
  }

  _expect(g_pairs[0].udp->srv_con != g_pairs[1].udp->srv_con,
          "both servers share one server connection");

  _server_send(&g_pairs[0]);
  _server_send(&g_pairs[1]);
  _pump(t0 + 5.0, _pred_decided);

  _expect_full_delivery(&g_pairs[0], 'A');
  _expect_full_delivery(&g_pairs[1], 'B');

  _pump(test_now() + 0.3, NULL);
  _case_end();
  if (g_failures == failures_before) printf("PASS [%s]\n", label);
}

/* ------------------------------------------------------------------ */
/* fc meter regression (#4/#11): fc_* counts stream bytes and never resets */
/* ------------------------------------------------------------------ */

/* fc_* meters count stream-body bytes, never wire bytes, and are not reset at
 * the handshake-complete seam. The poked value stands in for a frame that
 * overtakes EVT_CONNECTED; the honest path pins unit purity. */
static void _run_counter_case(void) {
  const char *label = "fc meter purity";
  int failures_before = g_failures;
  _case_begin(label);
  TestUdpServer *srv = _srv_add();
  if (!srv) { _case_end(); return; }

  const uint64_t POKED = 12345;   /* < BIG: neither enforcement nor threshold reacts */

  Pair_t *p = _pair_add(srv, BIG, BIG, MULTIFRAME, 0);
  if (!p || !p->udp->con) { _case_end(); return; }
  test_set_fc_rx_bytes(p->udp->con, POKED);

  double t0 = test_now();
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
  TestStreamView sm;
  bool has_sm = test_stream_view(p->udp->srv_con, p->srv_stream_id, &sm);
  _expect(has_sm && sm.tx_next_offset == MULTIFRAME,
          "server tx_next_offset is %llu after queueing %llu bytes",
          (unsigned long long)(has_sm ? sm.tx_next_offset : 0),
          (unsigned long long)MULTIFRAME);
  _expect(has_sm && sm.tx_sent_offset == 0,
          "server tx_sent_offset is %llu before drain, expected 0",
          (unsigned long long)(has_sm ? sm.tx_sent_offset : 0));
  TestConView srv_view;
  test_con_view(p->udp->srv_con, &srv_view);
  _expect(srv_view.fc_tx_bytes == 0,
          "server fc_tx_bytes is %llu immediately after send_stream, expected 0: "
          "accounting is still at enqueue",
          (unsigned long long)srv_view.fc_tx_bytes);

  _pump(t0 + 5.0, _pred_decided);

  /* Steady state: fc is stream body bytes exactly, on both sides of the
   * metering (rx by largest offset, tx by sent offset), and includes
   * the pre-seam stand-in. delivered == fc_rx - POKED ties it to the wire. */
  _expect(p->out.delivered == MULTIFRAME, "delivered %llu of %llu bytes",
          (unsigned long long)p->out.delivered, (unsigned long long)MULTIFRAME);
  TestConView cli_view;
  test_con_view(p->udp->con, &cli_view);
  test_con_view(p->udp->srv_con, &srv_view);
  test_stream_view(p->udp->srv_con, p->srv_stream_id, &sm);
  _expect(cli_view.fc_rx_bytes == POKED + MULTIFRAME,
          "client fc_rx_bytes is %llu, expected %llu (poked + stream bytes, never reset)",
          (unsigned long long)cli_view.fc_rx_bytes,
          (unsigned long long)(POKED + MULTIFRAME));
  _expect(srv_view.fc_tx_bytes == MULTIFRAME,
          "server fc_tx_bytes is %llu, expected %llu (sent payload, not wire size)",
          (unsigned long long)srv_view.fc_tx_bytes,
          (unsigned long long)MULTIFRAME);
  _expect(sm.tx_sent_offset == MULTIFRAME,
          "server tx_sent_offset is %llu after drain, expected %llu",
          (unsigned long long)sm.tx_sent_offset,
          (unsigned long long)MULTIFRAME);
  _expect(cli_view.fc_tx_bytes == 0,
          "client fc_tx_bytes is %llu, expected 0: the client queued no stream data",
          (unsigned long long)cli_view.fc_tx_bytes);
  _expect(srv_view.fc_rx_bytes == 0,
          "server fc_rx_bytes is %llu, expected 0: CRYPTO handshake bytes must not count",
          (unsigned long long)srv_view.fc_rx_bytes);

  Counters_t cli_now = _counters(p->udp->con), srv_now = _counters(p->udp->srv_con);

  /* fc monotonic across and past the seam — nothing decreases, ever. */
  _expect(cli_now.fc_rx >= p->cli_at_conn.fc_rx, "client fc_rx went backwards");
  _expect(srv_now.fc_tx >= p->srv_at_conn.fc_tx, "server fc_tx went backwards");

  _pump(test_now() + 0.3, NULL);
  _case_end();
  if (g_failures == failures_before) printf("PASS [%s]\n", label);
}

/* ------------------------------------------------------------------ */
/* Scaffolding                                                         */
/* ------------------------------------------------------------------ */

int main(void) {
  YAWT_Q_SecurityPolicy_t pol = *YAWT_q_security_get();
  pol.fc_threshold_percent = 75;
  pol.fc_auto_increase_factor = 2;
  YAWT_q_security_set(&pol);

  if (!test_net_make_cert("yawt_fc", &g_cert)) return 77;
  test_udp_init(&g_udp, &g_cert);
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

  /* An honest sender drains what fits, then resumes after the threshold raise. */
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

  /* Reordered packets are accepted once and counted, and the tail reassembles. */
  _run_reorder_case();

  /* Renewal traffic must be O(bytes/cap), never O(packets), past the cap. */
  _run_fc_renewal_spacing_case();

  /* #38: the library's own chunking has to address those chunks correctly. Limits
   * are wide open here so this can only fail on offsets, never on flow control. */
  _run_case("one write, several frames", (CaseCfg_t){
      .conn_limit = BIG, .stream_limit = BIG, .peer_send = MULTIFRAME,
      .split_writes = 0, .override_limits = 1 });

  /* Generation-namespaced CID lookup: endpoints coexisting in one process. */
  _run_two_clients_case();
  _run_two_servers_case();

  _run_counter_case();

  test_udp_free(&g_udp);
  gnutls_global_deinit();
  test_net_cleanup_cert(&g_cert);
  if (g_failures) {
    printf("%d check(s) failed across %d cases\n", g_failures, g_cases);
    return 1;
  }
  printf("flow control enforcement: %d cases passed\n", g_cases);
  return 0;
}
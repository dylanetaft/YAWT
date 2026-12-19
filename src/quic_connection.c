#include "quic_connection.h"
#include "quic.h"
#include "impl/quic_connection.h"
#include "impl/quic_types.h"
#include <stdio.h>
#include <string.h>
#include <uthash/uthash.h>
#include <allocnbuffer/slab.h>
#include "logger.h"
#include "security.h"
#include "corpus.h"
#include <arpa/inet.h>
#include <float.h>

#define SUD_META(sud) ((YAWT_Q_Stream_t *)((sud)->user_data[YAWT_UD_QUIC]))

// Process-wide event handler — installed via YAWT_q_con_set_event_handler.
// Defaults to a no-op so dispatch sites never need to null-check.
static void _noop_event_handler(YAWT_Q_Context_t *con,
                                 YAWT_Q_EventType_t event,
                                 YAWT_Q_EventParam_t param) {
  (void)con; (void)event; (void)param;
}
static YAWT_Q_EventHandler_t _event_handler = _noop_event_handler;

/* Delivery average is 4/5 old + 1/5 new, faster than the RTT smoother (7/8)
 * so a loss is remembered before the window has sat on it. The window does
 * not read this magnitude. 10 is one initial flight of full STREAM chunks
 * (each already fills a short-header packet). 2 is the floor so a loss cannot
 * stop the connection. 256 is a burst cap: there is no pacer. */
static const double _cc_ewma_old = 0.8;
static const double _cc_ewma_new = 0.2;
static const uint32_t _cc_cwnd_init = 10;
static const uint32_t _cc_cwnd_min = 2;
static const uint32_t _cc_cwnd_max = 256;

// Forward declarations
static void _drain_tx(YAWT_Q_Context_t *con, double now);
static void _cc_note(YAWT_Q_Context_t *con, double sample, double now);
static void _push_crypto_frames(YAWT_Q_Context_t *con);
static YAWT_Q_StreamUserData_t *_stream_meta_find(YAWT_Q_StreamUserData_t *streams, uint64_t stream_id);
static void _stream_close_event(YAWT_Q_Context_t *con, YAWT_Q_StreamUserData_t *sud);
static void _stream_free(YAWT_Q_Context_t *con, YAWT_Q_StreamUserData_t *sud);

// ----------------------------------------------------------------------
// Receive credit. Same growth as before — double the limit in place — but
// the trigger is bytes actually delivered (rx_next_offset), not the highest
// offset seen. A lost packet parks data in the reorder buffer without
// delivering it, and must not grow the window (C_BUGS_ADDRESSED.md #11).
// The doubled limit is clamped to delivered + the credit cap. The reorder
// slab has its own absolute cap and does not grow with delivery.
// ----------------------------------------------------------------------

static uint64_t _saturating_add(uint64_t a, uint64_t b) {
  if (a > UINT64_MAX - b) return UINT64_MAX;
  return a + b;
}

static uint64_t _min_u64(uint64_t a, uint64_t b) { return a < b ? a : b; }

// Connection flow-control credit cap: advertised MAX_DATA is never more than
// delivered + this. Not the reorder slab; that cap does not grow. 0 = unlimited.
static uint64_t _conn_fc_rx_cap(void) {
  uint64_t cap = YAWT_q_security_get()->max_conn_fc_rx_credit_bytes;
  return cap == 0 ? UINT64_MAX : cap;
}

// Per-stream flow-control credit cap. Independent of the connection credit
// cap: a STREAM_DATA_BLOCKED is answered with MAX_STREAM_DATA, a DATA_BLOCKED
// with MAX_DATA. The sender already has to obey both.
static uint64_t _stream_fc_rx_cap(void) {
  uint64_t own = YAWT_q_security_get()->max_stream_fc_rx_credit_bytes;
  return own == 0 ? UINT64_MAX : own;
}

// Stream RX credit consumed: the final size once known (FIN or RESET_STREAM),
// otherwise the delivery cursor. RFC 9000 §4.5: the final size is the amount
// of flow-control credit a stream consumes, so bytes the peer sent and then
// reset away still count.
static uint64_t _stream_rx_credit(const YAWT_Q_Stream_t *m) {
  if ((m->state & YAWT_Q_STREAM_RX_SIZE_KNOWN) &&
      m->rx_final_size > m->rx_next_offset)
    return m->rx_final_size;
  return m->rx_next_offset;
}

// Connection flow-control growth meter: each open stream's consumed credit,
// plus the final sizes of streams already closed. A closed tombstone is
// excluded here because its credit moved to rx_closed_final_size_sum at close, so
// reaping it later cannot change the advertised MAX_DATA. Not fc_rx_bytes,
// which counts gaps.
static uint64_t _conn_fc_rx_delivered(const YAWT_Q_Context_t *con) {
  uint64_t sum = con->streams.rx_closed_final_size_sum;
  YAWT_Q_StreamUserData_t *sud, *tmp;
  HASH_ITER(hh, con->streams.userdata, sud, tmp) {
    YAWT_Q_Stream_t *m = SUD_META(sud);
    if (m && m->close_time < 0.0) sum = _saturating_add(sum, _stream_rx_credit(m));
  }
  return sum;
}

// Double `current`, then clamp to delivered + cap. Never returns less than
// `current`: QUIC does not allow a limit to go down.
static uint64_t _raised_rx_limit(uint64_t current, uint64_t delivered, uint64_t cap) {
  uint64_t factor = YAWT_q_security_get()->fc_auto_increase_factor;
  if (factor == 0) factor = 2;
  uint64_t doubled = current > UINT64_MAX / factor ? UINT64_MAX : current * factor;
  uint64_t ceiling = _saturating_add(delivered, cap);
  if (doubled > ceiling) doubled = ceiling;
  return doubled > current ? doubled : current;
}

// Check if connection is in any closing state (RFC 9000 §10.2)
static bool _is_closing(const YAWT_Q_Context_t *con) {
  return (con->state & (YAWT_Q_STATE_SELF_CLOSE_CLOSING | YAWT_Q_STATE_PEER_CLOSE_DRAINING)) != 0;
}

// Record why a connection is closing. The actual EVT_CLOSE is emitted later,
// exactly once, by YAWT_q_con_free. reason is copied (bounded) so callers may
// pass transient buffers or string literals.
static void _record_close(YAWT_Q_Context_t *con, uint64_t code,
                          const char *reason, size_t reason_len,
                          YAWT_Q_ConnState_t state) {
  con->close_code = code;
  if (reason && reason_len) {
    if (reason_len >= sizeof(con->close_reason)) reason_len = sizeof(con->close_reason) - 1;
    memcpy(con->close_reason, reason, reason_len);
    con->close_reason[reason_len] = '\0';
  } else {
    con->close_reason[0] = '\0';
  }
  con->state |= state;
  con->closing_rx_count = 0;
}

// RFC 9000 §19.3.1: smallest = largest - ack_range; next largest = smallest - gap - 2.
// A computed packet number below zero is FRAME_ENCODING_ERROR. Returns 0 if the
// ranges underflow or cannot be decoded, 1 if they are well-formed.
static int _ack_ranges_valid(const YAWT_Q_Frame_ACK_t *ack) {
  if (!ack) return 0;
  if (ack->first_ack_range > ack->largest_ack) return 0;
  uint64_t smallest = ack->largest_ack - ack->first_ack_range;
  if (ack->ack_range_count == 0) return 1;
  if (!ack->ranges) return 0;

  YAWT_Q_ReadCursor_t rc = { .data = ack->ranges, .len = (size_t)-1, .cursor = 0, .err = YAWT_Q_OK };
  for (uint64_t i = 0; i < ack->ack_range_count; i++) {
    uint64_t gap, range;
    YAWT_q_varint_decode(&rc, &gap);
    YAWT_q_varint_decode(&rc, &range);
    if (rc.err != YAWT_Q_OK) return 0;
    if (gap > smallest || smallest - gap < 2 || (smallest - gap - 2) < range) return 0;
    smallest = smallest - gap - 2 - range;
  }
  return 1;
}

// Check if a packet number falls within any range acknowledged by an ACK frame.
// Walks the first range then the gap/range pairs from ack->ranges.
// Underflow is not treated as acknowledged; the caller must reject the frame.
static int _pn_is_acked(uint64_t pn, const YAWT_Q_Frame_ACK_t *ack) {
  if (ack->first_ack_range > ack->largest_ack) return 0;
  uint64_t hi = ack->largest_ack;
  uint64_t lo = hi - ack->first_ack_range;
  if (pn >= lo && pn <= hi) return 1;

  if (ack->ack_range_count == 0 || !ack->ranges) return 0;

  // Walk additional ranges: each is a gap/range varint pair
  // RFC 9000 §19.3.1: next largest = previous smallest - gap - 2
  YAWT_Q_ReadCursor_t rc = { .data = ack->ranges, .len = (size_t)-1, .cursor = 0, .err = YAWT_Q_OK };
  for (uint64_t i = 0; i < ack->ack_range_count; i++) {
    uint64_t gap, range;
    YAWT_q_varint_decode(&rc, &gap);
    YAWT_q_varint_decode(&rc, &range);
    if (rc.err != YAWT_Q_OK) break;
    if (gap > lo || lo - gap < 2 || (lo - gap - 2) < range) return 0;
    hi = lo - gap - 2;
    lo = hi - range;
    if (pn >= lo && pn <= hi) return 1;
  }
  return 0;
}

// RFC 9000 §13.2: ACK, PADDING, and CONNECTION_CLOSE do not elicit an ACK.
// ACK_ECN is an ACK. The app close is a CONNECTION_CLOSE. Anything else
// still in the slab can time a sample. ACK frames are popped at send, so
// they are not here; CLOSE stays until it is itself acknowledged.
static int _frame_is_ack_eliciting(YAWT_Q_Frame_Type_t type) {
  return type != YAWT_Q_FRAME_ACK &&
         type != YAWT_Q_FRAME_ACK_ECN &&
         type != YAWT_Q_FRAME_PADDING &&
         type != YAWT_Q_FRAME_CONNECTION_CLOSE &&
         type != YAWT_Q_FRAME_CONNECTION_CLOSE_APP;
}

// TX accounting for the maintained in-flight counter in YAWT_Q_Congestion_t.
// A STREAM frame is "in flight" while last_sent != 0: counted when _drain_tx
// marks it sent, uncounted when an ACK retires it or the retransmit timer
// marks it unsent.
static void _cc_stream_frame_gone(YAWT_Q_Context_t *con, const YAWT_Q_WireFrame_t *f) {
  if (f->type != YAWT_Q_FRAME_STREAM) return;
  if (f->last_sent != 0 && con->stats.cc.stream_in_flight > 0) con->stats.cc.stream_in_flight--;
}

static void _cc_stream_frame_unsent(YAWT_Q_Context_t *con, const YAWT_Q_WireFrame_t *f) {
  if (f->type != YAWT_Q_FRAME_STREAM) return;
  if (f->last_sent != 0 && con->stats.cc.stream_in_flight > 0) con->stats.cc.stream_in_flight--;
}

// Remove ACK'd frames from tx_buffer.
// Returns -1 if the ACK ranges underflow (FRAME_ENCODING_ERROR); nothing is retired.
// A valid ACK may also update the smoothed RTT, which the retransmit timer reads,
// and notes each retired in-flight STREAM frame as a delivery (1.0) for the send window.
static int _process_ack(YAWT_Q_Context_t *con, uint8_t level,
                         const YAWT_Q_Frame_ACK_t *ack, double now) {
  if (!_ack_ranges_valid(ack)) return -1;

  /* A reorder, or a repeat of the same largest, is not a new sample.
   * largest starts at 0, so the first packet (PN 0) is skipped. Copy the
   * send time before the pop. A new largest is recorded even when this
   * ACK yields no sample. */
  int new_largest = ack->largest_ack > con->largest_acked[level];
  double sent = 0;
  int have_sent = 0;
  int deliveries = 0;
  ANB_SlabIter_t iter = {0};
  size_t item_size;
  uint8_t *item;
  while ((item = ANB_slab_peek_item_iter(con->tx_buffer, &iter, &item_size)) != NULL) {
    YAWT_Q_WireFrame_t *f = NULL;
    if (!YAWT_q_wire_item(item, item_size, &f, NULL)) continue;
    if (f->level != level) continue;
    /* Never sent (both zero): packet_num is the placeholder 0, not a real
     * send. A timed-out frame has retransmit_count > 0 and keeps a real
     * packet_num, so a late ACK can still retire it below. */
    if (f->last_sent == 0 && f->retransmit_count == 0) continue;
    if (new_largest && !have_sent && f->last_sent != 0 &&
        f->packet_num == ack->largest_ack && _frame_is_ack_eliciting(f->type)) {
      sent = f->last_sent;
      have_sent = 1;
    }
    if (_pn_is_acked(f->packet_num, ack)) {
      /* Sample only a send still in flight; its timeout already sampled loss. */
      if (f->last_sent != 0 && f->type == YAWT_Q_FRAME_STREAM) deliveries++;
      _cc_stream_frame_gone(con, f);
      ANB_slab_pop_item(con->tx_buffer, &iter);
    }
  }
  if (new_largest) {
    con->largest_acked[level] = ack->largest_ack;
    if (have_sent && now >= sent) {
      /* 0 means no estimate yet, so the sample stands. Later: 7/8 old + 1/8 new.
       * Ack delay is not removed. Done before the delivery notes so a grow
       * in this ACK sees the round trip just measured. */
      double prev_rtt = con->stats.smoothed_rtt;
      double sample = now - sent;
      double smoothed = prev_rtt == 0.0 ? sample : (prev_rtt * 7.0 + sample) / 8.0;
      if (smoothed != con->stats.smoothed_rtt) {
        con->stats.smoothed_rtt = smoothed;
        YAWT_LOG(YAWT_LOG_DEBUG, "srtt: smoothed=%.6f largest=%lu level=%u",
                 con->stats.smoothed_rtt, ack->largest_ack, level);
      }
    }
  }
  for (int i = 0; i < deliveries; i++) _cc_note(con, 1.0, now);
  return 0;
}


/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief True while the app may still queue new data on this stream.
 * @note FIN_SENT rejects further send_stream() calls, but it does not mean the
 *       queued tail has drained. RESET_SENT and STOPPED_RECEIVED are stronger:
 *       they forbid sending STREAM frames for this stream at all.
 */

static inline bool _stream_state_allows_tx(const YAWT_Q_Stream_t *m) {
  return !(m->state & (YAWT_Q_STREAM_FIN_SENT | YAWT_Q_STREAM_RESET_SENT | YAWT_Q_STREAM_STOPPED_RECEIVED));
}

// True once further TX-side signals for this stream are pointless: RESET_SENT
// forbids STREAM frames (RFC 9000 §3.3), and either state makes
// STREAM_DATA_BLOCKED meaningless. Deliberately excludes FIN_SENT: data queued
// before the FIN still has to drain and can still be flow-control blocked.
static inline bool _stream_tx_must_not_send(const YAWT_Q_Stream_t *m) {
  return (m->state & (YAWT_Q_STREAM_RESET_SENT | YAWT_Q_STREAM_STOPPED_RECEIVED)) != 0;
}

// True when a queued TX frame can never be sent again. STREAM frames die only
// on RESET_SENT; a STOP_SENDING without a reset still has to deliver the queued
// tail and its FIN. STREAM_DATA_BLOCKED is moot after either.
static inline bool _tx_frame_dead(const YAWT_Q_WireFrame_t *f,
                                  const YAWT_Q_Stream_t *m) {
  if (!m || m->close_time >= 0.0) return true;
  if (f->type == YAWT_Q_FRAME_STREAM)
    return (m->state & YAWT_Q_STREAM_RESET_SENT) != 0;
  return _stream_tx_must_not_send(m);
}

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Check if stream should receive data.
 * @note Returns true if RX is active (no FIN received, no RESET received, not stopped by us).
 */
static inline bool _stream_should_rx(const YAWT_Q_Stream_t *m) {
  return !(m->state & (YAWT_Q_STREAM_FIN_RECEIVED | YAWT_Q_STREAM_RESET_RECEIVED | YAWT_Q_STREAM_STOPPED_SENT));
}

// Double the stream receive limit. `current_limit` is the value to double
// (our limit on the preemptive path, the peer's reported limit on BLOCKED).
// The result is clamped to delivered + the stream cap by set_stream_rx_limit.
// Returns 1 if the limit went up.
static int _fc_auto_adjust_stream_rx(YAWT_Q_Context_t *con, uint64_t stream_id, uint64_t current_limit) {
  if (!con || current_limit == 0) return 0;
  YAWT_Q_StreamUserData_t *sud = _stream_meta_find(con->streams.userdata, stream_id);
  if (!sud) return 0;
  if (!_stream_should_rx(SUD_META(sud))) return 0;
  uint64_t before = SUD_META(sud)->fc.rx_max_data;
  uint64_t new_limit = _raised_rx_limit(current_limit, SUD_META(sud)->rx_next_offset, _stream_fc_rx_cap());
  if (new_limit <= before) return 0;
  YAWT_q_con_set_stream_rx_limit(con, stream_id, new_limit);
  // Log only an actual raise: the setter clamps and refuses send-only streams.
  if (SUD_META(sud)->fc.rx_max_data <= before) return 0;
  YAWT_LOG(YAWT_LOG_INFO, "Stream %lu: auto-increased RX FC limit -> %lu", stream_id,
           SUD_META(sud)->fc.rx_max_data);
  return 1;
}

static int _fc_auto_adjust_conn_rx(YAWT_Q_Context_t *con, uint64_t current_limit) {
  if (!con || current_limit == 0) return 0;
  uint64_t before = con->local_fc.max_data;
  uint64_t new_limit = _raised_rx_limit(current_limit, _conn_fc_rx_delivered(con), _conn_fc_rx_cap());
  if (new_limit <= before) return 0;
  YAWT_LOG(YAWT_LOG_INFO, "Connection: auto-increased RX FC limit -> %lu", new_limit);
  YAWT_q_con_set_conn_rx_limit(con, new_limit);
  return con->local_fc.max_data > before;
}

// Return the byte count at which `pct` of `limit` is consumed. Division first
// so a varint-sized limit (up to 2^62-1) cannot overflow the multiply.
static uint64_t _fc_threshold(uint64_t limit, uint64_t pct) {
  return (limit / 100) * pct + ((limit % 100) * pct) / 100;
}

// Receiver credit low-water mark. Renew when remaining credit falls to the
// configured threshold (25% left at the default 75%), but never hold out for
// more than half the credit cap. The cap term matters once the advertised limit
// is cap-bound (limit == delivered + cap): past delivered > 3*cap the
// percentage threshold is permanently behind the delivery cursor, so a
// percentage-only test re-advertises on every delivered frame. Half the cap
// spaces renewals by cap/2 bytes instead, keeping MAX_DATA / MAX_STREAM_DATA
// traffic proportional to bytes transferred rather than packets received.
static uint64_t _fc_credit_low_water(uint64_t limit, uint64_t cap, uint64_t pct) {
  uint64_t consumed = _fc_threshold(limit, pct);
  uint64_t remaining = limit > consumed ? limit - consumed : 0;
  uint64_t half_cap = cap / 2;
  return remaining < half_cap ? remaining : half_cap;
}

// Courtesy warn + grow, measured from delivered bytes. A gap (lost packet)
// does not move rx_next_offset, so it does not cross the threshold and does
// not grow the window. The event fires only when the limit actually went up;
// current_limit is the value before the raise.
static void _preemptive_fc_stream_rx_limit_check(YAWT_Q_Context_t *con, YAWT_Q_StreamUserData_t *sud) {
  YAWT_Q_Stream_t *m = SUD_META(sud);
  uint64_t pct = YAWT_q_security_get()->fc_threshold_percent;
  if (m->fc.rx_max_data == 0 || pct == 0 || pct > 100) return;
  uint64_t low_water = _fc_credit_low_water(m->fc.rx_max_data, _stream_fc_rx_cap(), pct);
  uint64_t remaining = m->rx_next_offset < m->fc.rx_max_data
                     ? m->fc.rx_max_data - m->rx_next_offset : 0;
  if (remaining > low_water) return;

  uint64_t old_limit = m->fc.rx_max_data;
  uint64_t delivered = m->rx_next_offset;
  if (!_fc_auto_adjust_stream_rx(con, m->stream_id, old_limit)) return;

  YAWT_Q_FlowControlInfo_t info = {
    .type = YAWT_Q_FC_STREAM_RX,
    .stream_id = m->stream_id,
    .current_limit = old_limit,
    .consumed = delivered
  };
  YAWT_Q_EventParam_t param;
  param.P_EVT_FLOW_CONTROL.info = &info;
  param.P_EVT_FLOW_CONTROL.stream_ud = sud;
  _event_handler(con, YAWT_Q_EVT_FLOW_CONTROL, param);
}

static void _preemptive_fc_conn_rx_limit_check(YAWT_Q_Context_t *con) {
  uint64_t pct = YAWT_q_security_get()->fc_threshold_percent;
  if (con->local_fc.max_data == 0 || pct == 0 || pct > 100) return;
  uint64_t delivered = _conn_fc_rx_delivered(con);
  uint64_t low_water = _fc_credit_low_water(con->local_fc.max_data,
                                            _conn_fc_rx_cap(), pct);
  uint64_t remaining = delivered < con->local_fc.max_data
                     ? con->local_fc.max_data - delivered : 0;
  if (remaining > low_water) return;

  uint64_t old_limit = con->local_fc.max_data;
  if (!_fc_auto_adjust_conn_rx(con, old_limit)) return;

  YAWT_Q_FlowControlInfo_t info = {
    .type = YAWT_Q_FC_CONN_RX,
    .stream_id = 0,
    .current_limit = old_limit,
    .consumed = delivered
  };
  YAWT_Q_EventParam_t param;
  param.P_EVT_FLOW_CONTROL.info = &info;
  param.P_EVT_FLOW_CONTROL.stream_ud = NULL;
  _event_handler(con, YAWT_Q_EVT_FLOW_CONTROL, param);
}

// Informational TX alerts: our sent high-water reached the configured
// percentage of the peer's limit. Edge-triggered per advertised limit; the
// MAX_DATA / MAX_STREAM_DATA handlers re-arm when the window grows enough to
// put the threshold back above what we have already sent.
static bool _fc_tx_alert_needs_rearm(uint64_t limit, uint64_t sent) {
  uint64_t pct = YAWT_q_security_get()->fc_threshold_percent;
  if (pct == 0 || pct > 100) return false;
  return _fc_threshold(limit, pct) > sent;
}

static void _fc_stream_tx_threshold_check(YAWT_Q_Context_t *con,
                                          YAWT_Q_StreamUserData_t *sud) {
  YAWT_Q_Stream_t *m = SUD_META(sud);
  uint64_t pct = YAWT_q_security_get()->fc_threshold_percent;
  if (m->fc.tx_max_data == 0 || pct == 0 || pct > 100) return;
  if (m->state & YAWT_Q_STREAM_TX_THRESHOLD_SENT) return;
  if (m->tx_sent_offset < _fc_threshold(m->fc.tx_max_data, pct)) return;

  m->state |= YAWT_Q_STREAM_TX_THRESHOLD_SENT;

  YAWT_Q_FlowControlInfo_t info = {
    .type = YAWT_Q_FC_STREAM_TX,
    .stream_id = m->stream_id,
    .current_limit = m->fc.tx_max_data,
    .consumed = m->tx_sent_offset
  };
  YAWT_Q_EventParam_t param;
  param.P_EVT_FLOW_CONTROL.info = &info;
  param.P_EVT_FLOW_CONTROL.stream_ud = sud;
  _event_handler(con, YAWT_Q_EVT_FLOW_CONTROL, param);
}

static void _fc_conn_tx_threshold_check(YAWT_Q_Context_t *con) {
  uint64_t pct = YAWT_q_security_get()->fc_threshold_percent;
  if (con->peer_fc.max_data == 0 || pct == 0 || pct > 100) return;
  if (con->tx_threshold_sent) return;
  if (con->stats.fc_tx_bytes < _fc_threshold(con->peer_fc.max_data, pct)) return;

  con->tx_threshold_sent = true;

  YAWT_Q_FlowControlInfo_t info = {
    .type = YAWT_Q_FC_CONN_TX,
    .stream_id = 0,
    .current_limit = con->peer_fc.max_data,
    .consumed = con->stats.fc_tx_bytes
  };
  YAWT_Q_EventParam_t param;
  param.P_EVT_FLOW_CONTROL.info = &info;
  param.P_EVT_FLOW_CONTROL.stream_ud = NULL;
  _event_handler(con, YAWT_Q_EVT_FLOW_CONTROL, param);
}

// Edge-triggered protocol signals from the TX admission path in _drain_tx.
// The corresponding MAX_DATA / MAX_STREAM_DATA handlers clear these flags.
static void _conn_fc_block(YAWT_Q_Context_t *con) {
  if (con->data_blocked) return;
  con->data_blocked = true;
  if (YAWT_q_enqueue_frame_data_blocked(con, con->peer_fc.max_data) != YAWT_Q_OK) {
    YAWT_LOG(YAWT_LOG_ERROR, "failed to enqueue DATA_BLOCKED");
  }
}

static void _stream_fc_block(YAWT_Q_Context_t *con, uint64_t stream_id,
                             YAWT_Q_Stream_t *m) {
  // A FIN does not stop the queued tail: signal a block on it. Only a reset or
  // STOP_SENDING makes STREAM_DATA_BLOCKED meaningless.
  if (!m || _stream_tx_must_not_send(m)) return;
  if (m->state & YAWT_Q_STREAM_TX_BLOCKED_SENT) return;

  m->state |= YAWT_Q_STREAM_TX_BLOCKED_SENT;
  if (YAWT_q_enqueue_frame_stream_data_blocked(con, stream_id, m->fc.tx_max_data) != YAWT_Q_OK) {
    YAWT_LOG(YAWT_LOG_ERROR, "failed to enqueue STREAM_DATA_BLOCKED for stream %lu", stream_id);
  }
}

YAWT_Q_Context_t *_hash_cid = NULL;   // Hash table by our local CID

YAWT_Q_Context_t *YAWT_q_con_create(YAWT_Q_Con_Create_Info_t *info, double now) {
  if (info == NULL) return NULL;
  // Public entry: reject illegal CID lengths up front, before any allocation,
  // so the cid_set calls below are infallible (RFC 9000 §5.1, max 20).
  if (info->peer_cid.len > YAWT_Q_CID_LEN || info->original_dcid.len > YAWT_Q_CID_LEN ||
      info->local_cid.len > YAWT_Q_CID_LEN) {
    YAWT_LOG(YAWT_LOG_ERROR, "con_create: illegal CID length (peer=%u odcid=%u local=%u)",
             info->peer_cid.len, info->original_dcid.len, info->local_cid.len);
    return NULL;
  }
  // Mint before any allocation. A provided local CID (Retry) is adopted as-is;
  // len 0 means we choose one. A dead RNG must not leave a connection behind.
  YAWT_Q_Cid_t local_cid = info->local_cid;
  if (local_cid.len == 0) {
    local_cid.len = YAWT_Q_CID_LEN;
    if (YAWT_q_crypto_random_nonce(local_cid.id, local_cid.len) != 0) {
      YAWT_LOG(YAWT_LOG_ERROR, "con_create: failed to mint local CID");
      return NULL;
    }
  }
  YAWT_Q_Context_t *con = calloc(1, sizeof(YAWT_Q_Context_t));
  if (!con) return NULL;
  con->tx_pkt_size = YAWT_Q_DEFAULT_PKT_SIZE;
  // Must be set before crypto_init, which copies it as our_cid for the transport
  // params. On Retry this is the SCID we advertised, so the retried Initial lands here.
  con->cid = local_cid;
  (void)YAWT_q_cid_set(&con->peer_cid, info->peer_cid.id, info->peer_cid.len);
  (void)YAWT_q_cid_set(&con->original_dcid, info->original_dcid.id, info->original_dcid.len);
  con->endpoint_user_data = info->endpoint_user_data;
  con->version = 0;
  // Arm the idle timer at birth so a connection that never receives a valid
  // packet (e.g. inert retried Initial or blackholed peer) is still reaped.
  con->stats.last_rx = now;
  /* calloc leaves both at 0. 0 ewma is "total loss"; 0 cwnd sends no STREAM. */
  con->stats.cc.delivery_ewma = 1.0;
  con->stats.cc.stream_cwnd = _cc_cwnd_init;
  con->recv_buffer = ANB_slab_create(4096);
  con->tx_buffer = ANB_slab_create(4096);
  con->stream_rx = ANB_slab_create(4096);
  if (info->peer_addr.addr && info->peer_addr.len) {
    con->peer_addr.addr = malloc(info->peer_addr.len);
    memcpy(con->peer_addr.addr, info->peer_addr.addr, info->peer_addr.len);
    con->peer_addr.len = info->peer_addr.len;
  }   // else {NULL,0} — con is calloc'd
  con->local_fc = info->local_fc ? *info->local_fc : *YAWT_q_security_get_default_fc();
  // Clamp the advertised receive limits to the flow-control credit caps
  // (0 = unlimited). The slab cap is separate and does not grow. Transport
  // parameters are encoded from con->local_fc during crypto_init, so clamp
  // here or it never reaches the wire. Nothing is delivered yet, so the
  // delivered terms stay 0 and the initial limits are the binding ones.
  {
    uint64_t conn_cap = _conn_fc_rx_cap();
    uint64_t stream_cap = _stream_fc_rx_cap();
    con->local_fc.max_data = _min_u64(con->local_fc.max_data, conn_cap);
    con->local_fc.max_stream_data_bidi_local = _min_u64(con->local_fc.max_stream_data_bidi_local, stream_cap);
    con->local_fc.max_stream_data_bidi_remote = _min_u64(con->local_fc.max_stream_data_bidi_remote, stream_cap);
    con->local_fc.max_stream_data_uni = _min_u64(con->local_fc.max_stream_data_uni, stream_cap);
  }
  con->crypto = YAWT_q_crypto_init(info->is_server ? YAWT_Q_ROLE_SERVER : YAWT_Q_ROLE_CLIENT,
                                    info->cred,
                                    &info->original_dcid, &con->cid,
                                    &con->local_fc, &con->peer_fc, NULL);
  con->role = info->is_server ? YAWT_Q_ROLE_SERVER : YAWT_Q_ROLE_CLIENT;
  /* RFC 9000 §2.1: first local stream ID equals the type's low-2-bit value */
  if (con->role == YAWT_Q_ROLE_SERVER) {
    con->streams.next_local_stream_id_bidi = YAWT_Q_S_BIDI;
    con->streams.next_local_stream_id_uni  = YAWT_Q_S_UNI;
  } else {
    con->streams.next_local_stream_id_bidi = YAWT_Q_C_BIDI;
    con->streams.next_local_stream_id_uni  = YAWT_Q_C_UNI;
  }
  if (!info->is_server && info->hostname) {
    YAWT_q_crypto_set_hostname(con->crypto, info->hostname);
  }
  HASH_ADD(hh_cid, _hash_cid, cid.id, con->cid.len, con);

  YAWT_LOG(YAWT_LOG_INFO, "Created connection: CID=%s",
            YAWT_q_cid_to_hex(&con->cid));

  return con;
}

YAWT_Err_t YAWT_q_con_connect(const YAWT_Q_Endpoint_t *ep,
                              const YAWT_Q_Con_Create_Info_t *info, double now) {
  if (!ep || ep->role != YAWT_Q_ROLE_CLIENT || !info) return YAWT_Q_ERR_INVALID_PARAM;

  // Always minted. A dead RNG must not create a connection.
  YAWT_Q_Cid_t dcid;
  dcid.len = YAWT_Q_CID_LEN;
  if (YAWT_q_crypto_random_nonce(dcid.id, dcid.len) != 0) {
    YAWT_LOG(YAWT_LOG_ERROR, "con_connect: failed to mint DCID");
    return YAWT_Q_ERR_INTERNAL_ERROR;
  }

  YAWT_Q_Con_Create_Info_t ci = *info;
  ci.is_server = 0;
  ci.cred = ep->cred;
  ci.endpoint_user_data = ep->user_data;
  (void)YAWT_q_cid_set(&ci.peer_cid, dcid.id, dcid.len);   // minted 20, legal by construction
  (void)YAWT_q_cid_set(&ci.original_dcid, dcid.id, dcid.len);

  YAWT_Q_Context_t *con = YAWT_q_con_create(&ci, now);
  if (!con) return YAWT_Q_ERR_ALLOC;

  con->version = 0x00000001;

  if (YAWT_q_crypto_derive_initial_keys(con->crypto, &dcid) < 0) {
    YAWT_LOG(YAWT_LOG_ERROR, "Failed to derive initial keys for client DCID=%s",
              YAWT_q_cid_to_hex(&dcid));
    YAWT_q_con_free(&con);
    return YAWT_Q_ERR_INTERNAL_ERROR;
  }

  if (YAWT_q_crypto_start(con->crypto) < 0) {
    YAWT_LOG(YAWT_LOG_ERROR, "Failed to start TLS handshake");
    YAWT_q_con_free(&con);
    return YAWT_Q_ERR_INTERNAL_ERROR;
  }

  _push_crypto_frames(con);
  _drain_tx(con, now);

  YAWT_LOG(YAWT_LOG_INFO, "Client connection initiated: CID=%s, DCID=%s",
            YAWT_q_cid_to_hex(&con->cid), YAWT_q_cid_to_hex(&dcid));
  return YAWT_Q_OK;
}

// Global maintenance configuration
static YAWT_Q_MaintenanceConfig_t _maint_cfg = {
  .retransmit_initial = 0.5,
  .retransmit_min = 0.001,
  .min_maint_interval = 0.25,
};

// One frame sample. sample is 1.0 (this send was ACKed) or 0.0 (the retransmit
// timer gave up on it). Every sample moves the average. The window moves at
// most once per round trip: the first 1.0 only stamps last_grow, a later 1.0
// adds one frame, and a 0.0 halves. A burst at the same now() is one window
// change. 0 means never, so a repeat is last_cut == now only after a stamp.
// Callers pass the connection clock (ev_now or CLOCK_MONOTONIC), not 0.
static void _cc_note(YAWT_Q_Context_t *con, double sample, double now) {
  YAWT_Q_Congestion_t *cc = &con->stats.cc;
  cc->delivery_ewma = cc->delivery_ewma * _cc_ewma_old + sample * _cc_ewma_new;

  double base = con->stats.smoothed_rtt;
  if (base == 0.0) base = _maint_cfg.retransmit_initial;

  if (sample == 0.0) {
    if (cc->last_cut != 0.0 &&
        (now == cc->last_cut || (base > 0.0 && now - cc->last_cut < base)))
      return;
    uint32_t prev = cc->stream_cwnd;
    uint32_t next = prev / 2;
    if (next < _cc_cwnd_min) next = _cc_cwnd_min;
    cc->stream_cwnd = next;
    cc->last_cut = now;
    if (next != prev) {
      YAWT_LOG(YAWT_LOG_INFO, "cc: stream window %u -> %u on loss (ewma=%.3f)",
               prev, next, cc->delivery_ewma);
    }
    return;
  }

  /* First delivery stamps the clock. The initial window is held for one RTT. */
  if (cc->last_grow == 0.0) {
    cc->last_grow = now;
    return;
  }
  if (base > 0.0 && now - cc->last_grow < base) return;
  if (cc->last_cut != 0.0 && base > 0.0 && now - cc->last_cut < base) return;
  if (cc->stream_cwnd < _cc_cwnd_max) {
    cc->stream_cwnd++;
    YAWT_LOG(YAWT_LOG_DEBUG, "cc: stream window %u (ewma=%.3f)",
             cc->stream_cwnd, cc->delivery_ewma);
  }
  cc->last_grow = now;
}

// Internal teardown chokepoint (declared in impl/quic_connection.h). Call only
// outside event dispatch; applications use YAWT_q_con_close() instead.
void YAWT_q_con_free(YAWT_Q_Context_t **con) {
  if (con == NULL || *con == NULL) return;
  YAWT_Q_Context_t *c = *con;

  // Single close chokepoint: every teardown path funnels through here, so
  // emitting EVT_CLOSE once guarantees the app sees exactly one close per
  // connection regardless of how it died (peer CC, idle, closing expired,
  // future paths). Close triggers record code/reason on the connection;
  // they do not emit themselves.
  // H3/WT free their per-stream slots first, while their contexts still exist.
  // Streams already closed at runtime were announced then; do not fire a
  // second EVT_STREAM_CLOSE for their tombstones.
  //
  // The flag matters when a downstream slot is still set below: this function
  // returns without freeing and maintain calls it again after the retry delay.
  // Those retries must not replay the close events the app has already seen.
  YAWT_Q_StreamUserData_t *sud, *tmp;
  if (!c->close_events_sent) {
    c->close_events_sent = true;
    HASH_ITER(hh, c->streams.userdata, sud, tmp) {
      YAWT_Q_Stream_t *m = SUD_META(sud);
      if (m && m->close_time >= 0.0) continue;
      _stream_close_event(c, sud);
    }

    YAWT_Q_EventParam_t param;
    param.P_EVT_CLOSE.error_code = c->close_code;
    param.P_EVT_CLOSE.reason = c->close_reason;
    _event_handler(c, YAWT_Q_EVT_CLOSE, param);
  }

  // Check downstream connection-level slots
  bool downstream_clean = true;
  for (int slot = YAWT_UD_H3; slot <= YAWT_UD_WT; slot++) {
    if (c->user_data[slot] != NULL) {
      YAWT_LOG(YAWT_LOG_ERROR,
               "downstream protocol did not clean up connection slot %d for CID=%s",
               slot, YAWT_q_cid_to_hex(&c->cid));
      downstream_clean = false;
    }
  }

  // Check stream-level slots
  HASH_ITER(hh, c->streams.userdata, sud, tmp) {
    for (int slot = YAWT_UD_H3; slot <= YAWT_UD_WT; slot++) {
      if (sud->user_data[slot] != NULL) {
        YAWT_LOG(YAWT_LOG_ERROR,
                 "downstream protocol did not clean up stream %lu slot %d for CID=%s",
                 sud->stream_id, slot, YAWT_q_cid_to_hex(&c->cid));
        downstream_clean = false;
      }
    }
  }

  if (!downstream_clean) {
    c->stats.closing_at = 0;
    YAWT_LOG(YAWT_LOG_ERROR,
             "resetting closing_at for CID=%s, will retry cleanup",
             YAWT_q_cid_to_hex(&c->cid));
    return;
  }
  
  YAWT_LOG(YAWT_LOG_INFO, "CID:%s quic: destroying context", YAWT_q_cid_to_hex(YAWT_q_con_get_cid(c)));
  HASH_DELETE(hh_cid, _hash_cid, c);
  YAWT_q_crypto_free(c->crypto);
  ANB_slab_destroy(c->recv_buffer);
  ANB_slab_destroy(c->tx_buffer);
  ANB_slab_destroy(c->stream_rx);
  
  // Free every stream entry: QUIC and app slots, then the entry
  HASH_ITER(hh, c->streams.userdata, sud, tmp) {
    _stream_free(c, sud);
  }
  free(c->peer_addr.addr);
  free(c->retry_token);
  free(c);
  *con = NULL;
}

// RFC 9000 §10.2.3: CONNECTION_CLOSE level selection based on role and handshake state.
// Pre-handshake: server sends Initial + Handshake, client sends Handshake + 1-RTT.
// Post-handshake: send at Application level only.
static void _send_connection_close(YAWT_Q_Context_t *con, uint64_t error_code, uint64_t frame_type) {
  int hs_complete = YAWT_q_crypto_is_handshake_complete(con->crypto);

  if (hs_complete) {
    YAWT_q_enqueue_frame_connection_close(con, YAWT_Q_LEVEL_APPLICATION, error_code, frame_type);
  } else {
    if (con->role == YAWT_Q_ROLE_SERVER) {
      // Server: Initial + Handshake
      if (YAWT_q_crypto_key_level_available(con->crypto, YAWT_Q_LEVEL_INITIAL)) {
        YAWT_q_enqueue_frame_connection_close(con, YAWT_Q_LEVEL_INITIAL, error_code, frame_type);
      }
      if (YAWT_q_crypto_key_level_available(con->crypto, YAWT_Q_LEVEL_HANDSHAKE)) {
        YAWT_q_enqueue_frame_connection_close(con, YAWT_Q_LEVEL_HANDSHAKE, error_code, frame_type);
      }
    } else {
      // Client: Handshake + 1-RTT
      if (YAWT_q_crypto_key_level_available(con->crypto, YAWT_Q_LEVEL_HANDSHAKE)) {
        YAWT_q_enqueue_frame_connection_close(con, YAWT_Q_LEVEL_HANDSHAKE, error_code, frame_type);
      }
      YAWT_q_enqueue_frame_connection_close(con, YAWT_Q_LEVEL_APPLICATION, error_code, frame_type);
    }
  }
}

void YAWT_q_con_close(YAWT_Q_Context_t *con, uint64_t error_code) {
  if (!con || _is_closing(con)) return;

  _send_connection_close(con, error_code, 0);
  _record_close(con, error_code, "local close", sizeof("local close") - 1, YAWT_Q_STATE_SELF_CLOSE_CLOSING);
  YAWT_LOG(YAWT_LOG_INFO, "Closing connection: CID=%s, error=%lu",
            YAWT_q_cid_to_hex(&con->cid), error_code);
}

YAWT_Err_t YAWT_q_con_update_peer_cid(YAWT_Q_Context_t *con, const YAWT_Q_Cid_t *new_cid) {
  if (!con || !new_cid || new_cid->len == 0) return YAWT_Q_ERR_INVALID_PARAM;
  YAWT_Err_t err = YAWT_q_cid_set(&con->peer_cid, new_cid->id, new_cid->len);
  if (err != YAWT_Q_OK) return err;   // peer_cid untouched on rejection
  YAWT_LOG(YAWT_LOG_INFO, "Peer CID updated: %s", YAWT_q_cid_to_hex(&con->peer_cid));
  return YAWT_Q_OK;
}

void YAWT_q_con_set_user_data(YAWT_Q_Context_t *con, YAWT_Q_UserDataSlot_t slot, void *p) {
  if (con) con->user_data[slot] = p;
}

void *YAWT_q_con_get_user_data(YAWT_Q_Context_t *con, YAWT_Q_UserDataSlot_t slot) {
  return con ? con->user_data[slot] : NULL;
}

void YAWT_q_con_set_event_handler(YAWT_Q_EventHandler_t handler) {
  _event_handler = handler ? handler : _noop_event_handler;
}

static const char *_pkt_type_name(YAWT_Q_Packet_Type_t type) {
  switch (type) {
    case YAWT_Q_PKT_TYPE_INITIAL:  return "Initial";
    case YAWT_Q_PKT_TYPE_0RTT:    return "0-RTT";
    case YAWT_Q_PKT_TYPE_HANDSHAKE: return "Handshake";
    case YAWT_Q_PKT_TYPE_RETRY:   return "Retry";
    case YAWT_Q_PKT_TYPE_1RTT:    return "1-RTT";
    default:                       return "Unknown";
  }
}

YAWT_Q_Context_t *YAWT_q_con_find_by_cid(const YAWT_Q_Cid_t *cid) {
  if (!cid || cid->len == 0) return NULL;
  YAWT_Q_Context_t *con = NULL;
  HASH_FIND(hh_cid, _hash_cid, cid->id, cid->len, con);
  return con;
}


// True if the peer opened this stream. RFC 9000 §2.1: bit 0x01 of the ID
// is set for server-initiated streams.
static bool _stream_peer_opened(const YAWT_Q_Context_t *con, uint64_t stream_id) {
  bool server_initiated = (stream_id & 0x01) != 0;
  return server_initiated != (con->role == YAWT_Q_ROLE_SERVER);
}

// Find stream user data container by stream_id. Returns NULL if not found.
static YAWT_Q_StreamUserData_t *_stream_meta_find(YAWT_Q_StreamUserData_t *streams, uint64_t stream_id) {
  YAWT_Q_StreamUserData_t *sud = NULL;
  HASH_FIND(hh, streams, &stream_id, sizeof(stream_id), sud);
  return sud;
}

// Initialize stream flow control from the current transport parameters.
// Called when metadata is first created (first send or first received frame),
// so the limits are always the ones in force at first use.
static void _stream_fc_init(const YAWT_Q_Context_t *con, YAWT_Q_Stream_t *m) {
  uint64_t stream_id = m->stream_id;
  bool is_bidi = (stream_id & 0x02) == 0;
  bool we_initiated = !_stream_peer_opened(con, stream_id);

  if (is_bidi) {
    if (we_initiated) {
      m->fc.tx_max_data = con->peer_fc.max_stream_data_bidi_remote;
      m->fc.rx_max_data = con->local_fc.max_stream_data_bidi_local;
    } else {
      m->fc.tx_max_data = con->peer_fc.max_stream_data_bidi_local;
      m->fc.rx_max_data = con->local_fc.max_stream_data_bidi_remote;
    }
  } else {
    // Unidirectional: only one direction is active
    if (we_initiated) {
      m->fc.tx_max_data = con->peer_fc.max_stream_data_uni;
      m->fc.rx_max_data = 0;
    } else {
      m->fc.tx_max_data = 0;
      m->fc.rx_max_data = con->local_fc.max_stream_data_uni;
    }
  }
}

// Create one stream entry and add it to the con->streams.userdata hash.
// Flow control is initialized here, from the current transport parameters, so
// lazy allocation cannot freeze pre-handshake limits. Pure allocation: no
// limit, watermark, or event logic.
static YAWT_Q_StreamUserData_t *_stream_alloc(YAWT_Q_Context_t *con, uint64_t stream_id) {
  YAWT_Q_StreamUserData_t *sud = calloc(1, sizeof(*sud));
  if (!sud) return NULL;
  sud->stream_id = stream_id;

  // Malloc QUIC stream metadata
  YAWT_Q_Stream_t *meta = (YAWT_Q_Stream_t *)malloc(sizeof(YAWT_Q_Stream_t));
  if (!meta) {
    free(sud);
    return NULL;
  }
  memset(meta, 0, sizeof(*meta));
  meta->stream_id = stream_id;
  meta->close_time = -1.0;
  _stream_fc_init(con, meta);
  sud->user_data[YAWT_UD_QUIC] = meta;

  HASH_ADD(hh, con->streams.userdata, stream_id, sizeof(sud->stream_id), sud);
  return sud;
}

// Open or find the stream named by a received frame.
//
// Peer-initiated IDs are materialized as a range: RFC 9000 §2.1 says using a
// higher ID opens every lower ID of that type. streams.peer_opened_* counts
// peer streams ever opened (the watermark + 1), so an absent entry below it is
// a reaped stream and the frame is ignored. A frame at or above the watermark
// must fit local_fc.max_streams_*, or it is STREAM_LIMIT_ERROR.
//
// Locally initiated IDs stay lazy: the app opens them, so a frame that names
// one only allocates that ID. Held: §19.5/§19.10 STREAM_STATE_ERROR for a
// locally initiated ID at/above next_local_stream_id; direction/state policing
// is a later phase.
//
// Returns YAWT_Q_OK with *out set (live stream), YAWT_Q_OK with *out NULL
// (tombstone, reaped, or local allocation failure: ignore the frame), or an
// error after queueing CONNECTION_CLOSE.
static YAWT_Err_t _stream_rx_open(YAWT_Q_Context_t *con, uint64_t stream_id,
                                  YAWT_Q_Frame_Type_t frame_type,
                                  YAWT_Q_StreamUserData_t **out) {
  *out = NULL;
  if (_is_closing(con)) return YAWT_Q_OK;
  uint64_t index = stream_id >> 2;

  if (!_stream_peer_opened(con, stream_id)) {
    // Locally initiated: the app controls the watermark. Keep lazy allocation.
    YAWT_Q_StreamUserData_t *sud = _stream_meta_find(con->streams.userdata, stream_id);
    if (sud) {
      YAWT_Q_Stream_t *m = SUD_META(sud);
      if (!m || m->close_time >= 0.0) {
        YAWT_LOG(YAWT_LOG_DEBUG, "RX: Stream %lu is closed, ignoring frame", stream_id);
        return YAWT_Q_OK;
      }
      *out = sud;
      return YAWT_Q_OK;
    }
    sud = _stream_alloc(con, stream_id);
    if (!sud) {
      YAWT_LOG(YAWT_LOG_ERROR, "RX: Failed to allocate stream metadata for stream %lu", stream_id);
      return YAWT_Q_OK;
    }
    YAWT_LOG(YAWT_LOG_INFO, "RX: Stream %lu: new local-side metadata allocated", stream_id);
    *out = sud;
    return YAWT_Q_OK;
  }

  bool bidi = (stream_id & 0x02) == 0;
  uint64_t opened = bidi ? con->streams.peer_opened_bidi
                         : con->streams.peer_opened_uni;
  uint64_t limit = bidi ? con->local_fc.max_streams_bidi
                        : con->local_fc.max_streams_uni;

  if (index < opened) {
    // Already opened. No entry means it closed and was reaped: ignore the
    // late frame rather than resurrecting metadata.
    YAWT_Q_StreamUserData_t *sud = _stream_meta_find(con->streams.userdata, stream_id);
    if (!sud) return YAWT_Q_OK;
    YAWT_Q_Stream_t *m = SUD_META(sud);
    if (!m || m->close_time >= 0.0) {
      YAWT_LOG(YAWT_LOG_DEBUG, "RX: Stream %lu is closed, ignoring frame", stream_id);
      return YAWT_Q_OK;
    }
    *out = sud;
    return YAWT_Q_OK;
  }

  // RFC 9000 §4.6: the peer may not open index >= the cumulative limit.
  if (index >= limit) {
    YAWT_LOG(YAWT_LOG_ERROR, "STREAM_LIMIT_ERROR: stream %lu index %lu >= limit %lu",
             stream_id, index, limit);
    _send_connection_close(con, YAWT_Q_ERR_STREAM_LIMIT_ERROR, frame_type);
    _record_close(con, YAWT_Q_ERR_STREAM_LIMIT_ERROR, "stream limit exceeded",
                  sizeof("stream limit exceeded") - 1,
                  YAWT_Q_STATE_SELF_CLOSE_CLOSING);
    return YAWT_Q_ERR_STREAM_LIMIT_ERROR;
  }

  // Materialize the implicit gap [opened, index]. On allocation failure the
  // packet cannot be stored; close rather than ACK data that was dropped.
  uint64_t first = opened;
  for (uint64_t i = first; i <= index; i++) {
    uint64_t id = (i << 2) | (stream_id & 0x03);
    if (_stream_meta_find(con->streams.userdata, id)) continue;
    if (!_stream_alloc(con, id)) {
      YAWT_LOG(YAWT_LOG_ERROR, "RX: Failed to allocate stream metadata for stream %lu", id);
      _send_connection_close(con, YAWT_Q_ERR_INTERNAL_ERROR, frame_type);
      _record_close(con, YAWT_Q_ERR_INTERNAL_ERROR, "stream metadata allocation failed",
                    sizeof("stream metadata allocation failed") - 1,
                    YAWT_Q_STATE_SELF_CLOSE_CLOSING);
      return YAWT_Q_ERR_ALLOC;
    }
  }
  if (bidi) con->streams.peer_opened_bidi = index + 1;
  else      con->streams.peer_opened_uni  = index + 1;

  if (first == index) {
    YAWT_LOG(YAWT_LOG_INFO, "RX: Stream %lu: new peer metadata allocated", stream_id);
  } else {
    uint64_t first_id = (first << 2) | (stream_id & 0x03);
    YAWT_LOG(YAWT_LOG_INFO, "RX: Streams %lu..%lu: new peer metadata allocated",
             first_id, stream_id);
  }
  *out = _stream_meta_find(con->streams.userdata, stream_id);
  if (*out) {
    YAWT_Q_Stream_t *m = SUD_META(*out);
    if (!m || m->close_time >= 0.0) {
      YAWT_LOG(YAWT_LOG_DEBUG, "RX: Stream %lu is closed, ignoring frame", stream_id);
      *out = NULL;
    }
  }
  return YAWT_Q_OK;
}

YAWT_Q_StreamUserData_t *YAWT_q_con_get_stream_userdata(YAWT_Q_Context_t *con, uint64_t stream_id) {
  if (!con) return NULL;
  return _stream_meta_find(con->streams.userdata, stream_id);
}

// Tell the upper layers a stream is going away, so they free and clear their
// slot. Called only from maintain and con_free, never inside an event handler.
static void _stream_close_event(YAWT_Q_Context_t *con, YAWT_Q_StreamUserData_t *sud) {
  YAWT_Q_EventParam_t param;
  param.P_EVT_STREAM_CLOSE.stream_id = sud->stream_id;
  param.P_EVT_STREAM_CLOSE.stream_ud = sud;
  _event_handler(con, YAWT_Q_EVT_STREAM_CLOSE, param);
}

// Free one stream entry: QUIC metadata, any app slot left behind, then the
// entry itself. Pure memory reclamation: the final-size credit was moved to
// the connection at close, and EVT_STREAM_CLOSE already fired. H3/WT slots
// are normally NULL by now; if not, the app did not forward the close event.
static void _stream_free(YAWT_Q_Context_t *con, YAWT_Q_StreamUserData_t *sud) {
  YAWT_Q_Stream_t *m = SUD_META(sud);
  free(m);
  free(sud->user_data[YAWT_UD_APP]);
  HASH_DEL(con->streams.userdata, sud);
  free(sud);
}

uint64_t YAWT_q_con_next_stream_id(YAWT_Q_Context_t *con, bool is_bidi) {
  if (!con) return 0;
  // RFC 9000 §2.1: per-role, per-direction IDs step by 4. Counters are seeded
  // in con_create.
  uint64_t *next = is_bidi ? &con->streams.next_local_stream_id_bidi
                           : &con->streams.next_local_stream_id_uni;
  uint64_t id = *next;
  *next = id + 4;
  return id;
}

// RFC 9000 §4.5: Validate stream data against known final size.
// Returns YAWT_Q_OK if data is within bounds, YAWT_Q_ERR_FINAL_SIZE_ERROR if violation.
// Updates rx_final_size if FIN is set and final size not yet known. A RESET_STREAM
// final size counts too: after a reset, the final size is fixed and a later FIN
// or data beyond it is a violation.
static YAWT_Err_t _check_final_size(YAWT_Q_StreamUserData_t *sud, uint64_t offset, uint64_t data_len, int fin) {
  uint64_t end = offset + data_len;
  bool final_known = SUD_META(sud)->state & YAWT_Q_STREAM_RX_SIZE_KNOWN;

  if (final_known) {
    if (end > SUD_META(sud)->rx_final_size) {
      YAWT_LOG(YAWT_LOG_ERROR, "FINAL_SIZE_ERROR: stream %lu data at offset %lu len %lu exceeds final size %lu",
               SUD_META(sud)->stream_id, offset, data_len, SUD_META(sud)->rx_final_size);
      return YAWT_Q_ERR_FINAL_SIZE_ERROR;
    }
    if (fin && end != SUD_META(sud)->rx_final_size) {
      YAWT_LOG(YAWT_LOG_ERROR, "FINAL_SIZE_ERROR: stream %lu conflicting final size %lu (expected %lu)",
               SUD_META(sud)->stream_id, end, SUD_META(sud)->rx_final_size);
      return YAWT_Q_ERR_FINAL_SIZE_ERROR;
    }
  } else if (fin) {
    SUD_META(sud)->rx_final_size = end;
    SUD_META(sud)->state |= YAWT_Q_STREAM_RX_SIZE_KNOWN;
  }
  
  return YAWT_Q_OK;
}

// stream_rx item: YAWT_Q_Frame_Stream_t, then data_len payload bytes.
// The stored data pointer is not usable. The slab moves items. A view
// always points data at the bytes after the header of the item just peeked.
// Payload ceiling is the datagram we advertise (YAWT_Q_MAX_RX_PKT_SIZE).
// A conforming frame is smaller than that datagram.

static int _rx_reorder_view(uint8_t *item, size_t item_size, YAWT_Q_Frame_Stream_t *view) {
  if (!item || item_size < sizeof(*view)) return 0;
  memcpy(view, item, sizeof(*view));
  if (view->data_len > item_size - sizeof(*view)) return 0;
  view->data = item + sizeof(*view);
  return 1;
}

// Drain contiguous stream frames from rx buffer for a given stream.
// RFC 9000 §2.2: endpoints MUST deliver stream data as an ordered byte stream,
// requiring buffering of out-of-order data up to the flow control limit.
// This function is the reassembly mechanism — it delivers buffered frames
// once the gap is filled and rx_next_offset is reached.
// Returns YAWT_Q_OK on success, or YAWT_Q_ERR_FINAL_SIZE_ERROR on violation
static YAWT_Err_t _drain_stream_rx(YAWT_Q_Context_t *con, YAWT_Q_StreamUserData_t *sud) {
  ANB_SlabIter_t iter = {0};
  size_t item_size;
  uint8_t *item;
  for (;;) {
    item = ANB_slab_peek_item_iter(con->stream_rx, &iter, &item_size);
    if (item == NULL) break;
    YAWT_Q_Frame_Stream_t view;
    if (!_rx_reorder_view(item, item_size, &view)) {
      YAWT_LOG(YAWT_LOG_ERROR, "discarding undersized stream reorder item (%zu)", item_size);
      ANB_slab_pop_item(con->stream_rx, &iter);
      continue;
    }
    if (view.stream_id != SUD_META(sud)->stream_id) continue;

    uint64_t end = view.offset + view.data_len;

    // Real gap: chunk starts beyond the cursor — leave buffered, scan forward.
    if (view.offset > SUD_META(sud)->rx_next_offset) continue;

    // Remove duplicates, except for fin with 0 len
    // This will be processed normally
    if (end <= SUD_META(sud)->rx_next_offset &&
        !(view.fin && view.data_len == 0 &&
          view.offset == SUD_META(sud)->rx_next_offset)) {
      ANB_slab_pop_item(con->stream_rx, &iter);
      continue;
    }

    // Straddle or exact (offset <= rx_next_offset < end): an overlapping
    // retransmit may cover the cursor. Slide the unseen suffix to the front
    // of the payload so a later peek, which always points data at that front,
    // does not redeliver the prefix. skip == 0 for the exact case.
    uint64_t skip = SUD_META(sud)->rx_next_offset - view.offset;
    if (skip > 0) {
      memmove(view.data, view.data + skip, (size_t)(view.data_len - skip));
      view.data_len -= skip;
      view.offset = SUD_META(sud)->rx_next_offset;
      YAWT_Q_Frame_Stream_t *stored = (YAWT_Q_Frame_Stream_t *)item;
      stored->offset = view.offset;
      stored->data_len = view.data_len;
      stored->data = NULL;
    }

    // RFC 9000 §4.5: Validate buffered data against known final size
    YAWT_Err_t fs_err = _check_final_size(sud, view.offset, view.data_len, view.fin);
    if (fs_err != YAWT_Q_OK) return fs_err;

    YAWT_LOG(YAWT_LOG_DEBUG, "Stream %lu: delivered %lu bytes at offset %lu",
              SUD_META(sud)->stream_id, view.data_len, view.offset);
    SUD_META(sud)->rx_next_offset += view.data_len;

    if (view.fin) {
      SUD_META(sud)->state |= YAWT_Q_STREAM_FIN_RECEIVED;
      YAWT_LOG(YAWT_LOG_INFO, "Stream %lu: RX finalized (buffered FIN drained at offset %lu)",
               SUD_META(sud)->stream_id, view.offset + view.data_len);
    }

    YAWT_Q_EventParam_t param;
    param.P_EVT_STREAM.frame = &view;
    param.P_EVT_STREAM.stream_ud = sud;
    _event_handler(con, YAWT_Q_EVT_STREAM, param);

    ANB_slab_pop_item(con->stream_rx, &iter);

    // The handler may have abandoned RX for this stream (stop_sending), or
    // this frame carried the FIN. Either way nothing buffered for it is
    // deliverable now. stop_sending does not touch the reorder buffer; the
    // maintain sweep reclaims whatever is left.
    if (!_stream_should_rx(SUD_META(sud))) break;

    // peek_item_iter is forward-only, but buffered frames are in arrival
    // (not offset) order. Delivering this chunk advanced rx_next_offset, so
    // the next contiguous chunk may sit *behind* the current cursor. Restart
    // the scan from the front so it is found in this same drain pass.
    iter = (ANB_SlabIter_t){0};
  }

  return YAWT_Q_OK;
}

// Push outbound CRYPTO frames into tx_buffer.
// Splits one batch of TLS data per level into packet-sized chunks at increasing offsets.
// Assumes each level produces a single batch over the connection's lifetime (no 0-RTT,
// session tickets disabled, no post-handshake client auth) — so per-call offsets
// starting at 0 are correct.
//
// CRYPTO frame header: 1 type byte + up to 4-byte offset varint + up to
// 4-byte length varint. The live chunk follows the packet we will send,
// not this constant. Levels 0-2 use the handshake ceiling; level 3 uses
// the 1-RTT ceiling. At the 1350 default the handshake chunk is 1272.
#define YAWT_Q_CRYPTO_FRAME_HDR_MAX 9

static size_t _crypto_chunk_max(const YAWT_Q_Context_t *con, int lvl) {
  int handshake = lvl <= YAWT_Q_LEVEL_HANDSHAKE;
  size_t pkt = _calc_tx_udp_payload_size(con, handshake);
  size_t overhead = handshake ? (size_t)YAWT_Q_LONG_HDR_OVERHEAD
                              : (size_t)YAWT_Q_SHORT_HDR_OVERHEAD;
  if (pkt <= overhead + YAWT_Q_CRYPTO_FRAME_HDR_MAX) return 0;
  return pkt - overhead - YAWT_Q_CRYPTO_FRAME_HDR_MAX;
}

static void _push_crypto_frames(YAWT_Q_Context_t *con) {
  for (int lvl = 0; lvl < 4; lvl++) {
    size_t data_len;
    const uint8_t *data = YAWT_q_crypto_pop_tx(con->crypto, lvl, &data_len);
    if (!data) continue;

    size_t chunk_max = _crypto_chunk_max(con, lvl);
    if (chunk_max == 0) {
      YAWT_LOG(YAWT_LOG_ERROR, "CRYPTO chunk budget is 0 at level %d", lvl);
      continue;
    }

    uint64_t off = 0;
    while (off < data_len) {
      size_t chunk = data_len - off;
      if (chunk > chunk_max) chunk = chunk_max;

      YAWT_Q_Frame_Crypto_t cf = { .offset = off, .len = chunk, .data = (uint8_t *)data + off };
      YAWT_Err_t err = YAWT_q_enqueue_frame_crypto(con, lvl, &cf);
      if (err != YAWT_Q_OK) {
        YAWT_LOG(YAWT_LOG_ERROR, "encode CRYPTO frame failed for level %d at offset %lu: %s",
                 lvl, off, YAWT_err_str(err));
        break;
      }

      YAWT_LOG(YAWT_LOG_DEBUG, "queued CRYPTO frame: level=%d, offset=%lu, %zu bytes",
               lvl, off, chunk);
      off += chunk;
    }
  }
}

// RFC 9000 §12.4: frames allowed per packet type
static int _frame_allowed_in_packet(YAWT_Q_Frame_Type_t frame, YAWT_Q_Packet_Type_t pkt_type) {
  switch (pkt_type) {
    case YAWT_Q_PKT_TYPE_INITIAL:
      return frame == YAWT_Q_FRAME_PADDING || frame == YAWT_Q_FRAME_PING ||
             frame == YAWT_Q_FRAME_ACK || frame == YAWT_Q_FRAME_ACK_ECN ||
             frame == YAWT_Q_FRAME_CRYPTO || frame == YAWT_Q_FRAME_CONNECTION_CLOSE;
    case YAWT_Q_PKT_TYPE_HANDSHAKE:
      // ACK_ECN is allowed wherever ACK is (§12.4 Table 3): an ECN-enabled peer
      // answers our Handshake packets with it, and rejecting it would close the
      // connection over a frame we can otherwise process fine.
      return frame == YAWT_Q_FRAME_PADDING || frame == YAWT_Q_FRAME_PING ||
             frame == YAWT_Q_FRAME_ACK || frame == YAWT_Q_FRAME_ACK_ECN ||
             frame == YAWT_Q_FRAME_CRYPTO || frame == YAWT_Q_FRAME_CONNECTION_CLOSE ||
             frame == YAWT_Q_FRAME_HANDSHAKE_DONE;
    case YAWT_Q_PKT_TYPE_0RTT:
      // Unreachable in this tree: no early-data keys are ever derived, so 0-RTT
      // packets are skipped for lack of keys before any frame is parsed. Kept
      // correct anyway so nothing built on this branch later inherits a rule
      // §12.4 contradicts.
      // App CONNECTION_CLOSE (0x1d) IS allowed in 0-RTT ("IH01"); honouring a
      // peer's close beats turning it into our own PROTOCOL_VIOLATION.
      // Table 3 puts RETIRE_CONNECTION_ID at "__01", so it stays allowed here;
      // Rust restricts it to 1-RTT, which is the wrong reading.
      return frame != YAWT_Q_FRAME_CRYPTO && frame != YAWT_Q_FRAME_CONNECTION_CLOSE &&
             frame != YAWT_Q_FRAME_HANDSHAKE_DONE &&
             frame != YAWT_Q_FRAME_NEW_TOKEN;
    case YAWT_Q_PKT_TYPE_1RTT:
      return 1; 
      break;
    default:
      return 1;
  }
}

// This function parses and dispatches rx quic frames.
// An ack-eliciting frame is reported to the caller, on success only. The
// caller records the packet number; this function does not enqueue an ACK.
static YAWT_Err_t _handle_frames(YAWT_Q_Context_t *con,
                                 YAWT_Q_Packet_t *pkt, double now,
                                 int *ack_eliciting) {
  YAWT_Err_t err = YAWT_Q_OK;
  int requires_ack = 0;
  YAWT_Q_ReadCursor_t frc = { .data = pkt->payload, .len = pkt->payload_len, .cursor = 0, .err = YAWT_Q_OK };
  int frame_count = 0;
  // Frame type the parser last looked at. YAWT_q_parse_frame sets .type before
  // it can fail, so this names the offending frame in the CONNECTION_CLOSE even
  // when the parse aborted mid-frame. 0 (PADDING) if the type varint itself was
  // unreadable, which is what RFC 9000 §19.19 wants for an unknown frame.
  YAWT_Q_Frame_Type_t last_type = 0;

  while (frc.cursor < frc.len && frc.err == YAWT_Q_OK) {
    YAWT_Q_Frame_t frame;
    YAWT_q_parse_frame(&frc, pkt->type, &frame);
    last_type = frame.type;
    if (frc.err != YAWT_Q_OK) break;
    YAWT_LOG(YAWT_LOG_DEBUG, "Parsed Frame: type=0x%02x, cursor=%zu, len=%zu",
             frame.type, frc.cursor, frc.len);
    frame_count++;

    // RFC 9000 §12.4: reject frames not allowed in this packet type
    if (!_frame_allowed_in_packet(frame.type, pkt->type)) {
      YAWT_LOG(YAWT_LOG_WARN, "PROTOCOL_VIOLATION: frame 0x%02x not allowed in %s",
               frame.type, _pkt_type_name(pkt->type));
      return YAWT_Q_ERR_INVALID_PACKET;
    }

    // RFC 9000 §13.2. One packet, one record. The caller stores the PN.
    if (_frame_is_ack_eliciting(frame.type))
      requires_ack = 1;

    switch (frame.type) {
      case YAWT_Q_FRAME_PADDING:
      case YAWT_Q_FRAME_PING:
        break;

      // ACK_ECN's ECN counts are parsed and dropped (YAWT has no ECN support),
      // but its ACK ranges still retire sent frames — leaving them unprocessed
      // would retransmit the whole window.
      case YAWT_Q_FRAME_ACK:
      case YAWT_Q_FRAME_ACK_ECN: {
        const YAWT_Q_Frame_ACK_t *ack =
            frame.type == YAWT_Q_FRAME_ACK_ECN ? &frame.ack_ecn.ack : &frame.ack;
        YAWT_LOG(YAWT_LOG_DEBUG, "ACK%s: largest=%lu, first_range=%lu",
                 frame.type == YAWT_Q_FRAME_ACK_ECN ? "_ECN" : "",
                 ack->largest_ack, ack->first_ack_range);
        if (_process_ack(con, YAWT_q_pkt_type_to_level(pkt->type), ack, now) != 0) {
          YAWT_LOG(YAWT_LOG_ERROR, "FRAME_ENCODING_ERROR: ACK range underflow (largest=%lu, first_range=%lu)",
                   ack->largest_ack, ack->first_ack_range);
          _send_connection_close(con, YAWT_Q_ERR_FRAME_ENCODING_ERROR, frame.type);
          _record_close(con, YAWT_Q_ERR_FRAME_ENCODING_ERROR, "ACK range underflow",
                        sizeof("ACK range underflow") - 1,
                        YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          return YAWT_Q_ERR_FRAME_ENCODING_ERROR;
        }
        break;
      }

      case YAWT_Q_FRAME_CRYPTO: {
        YAWT_LOG(YAWT_LOG_INFO, "Received CRYPTO frame (pkt=%d): offset=%lu, len=%lu",
                  pkt->type, frame.crypto.offset, frame.crypto.len);

        YAWT_Err_t feed_err = YAWT_q_crypto_feed(con->crypto, &frame);
        if (feed_err == YAWT_Q_ERR_CRYPTO_BUFFER_EXCEEDED) {
          YAWT_LOG(YAWT_LOG_ERROR, "CRYPTO_BUFFER_EXCEEDED at level %d", YAWT_q_pkt_type_to_level(pkt->type));
          _send_connection_close(con, YAWT_Q_ERR_CRYPTO_BUFFER_EXCEEDED, YAWT_Q_FRAME_CRYPTO);
          _record_close(con, YAWT_Q_ERR_CRYPTO_BUFFER_EXCEEDED, "crypto buffer exceeded", sizeof("crypto buffer exceeded") - 1, YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          return feed_err;
        }
        if (feed_err == YAWT_Q_ERR_TLS_ALERT) {
          uint8_t alert_code = YAWT_q_crypto_get_tls_alert(con->crypto);
          uint64_t crypto_error = 0x0100 + alert_code;
          YAWT_LOG(YAWT_LOG_ERROR, "TLS alert received: code=%d, sending CRYPTO_ERROR 0x%lx", alert_code, crypto_error);
          _send_connection_close(con, crypto_error, YAWT_Q_FRAME_CRYPTO);
          _record_close(con, crypto_error, "TLS alert", sizeof("TLS alert") - 1, YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          return feed_err;
        }
        if (feed_err != YAWT_Q_OK) {
          YAWT_LOG(YAWT_LOG_ERROR, "crypto_feed failed: %s", YAWT_err_str(feed_err));
          return feed_err;
        }

        // RFC 9000 §7.3: a connection-ID transport parameter was missing or did
        // not match the CID we observed. Checked during the TLS extension
        // callback. Close before the handshake-complete block so EVT_CONNECTED
        // never fires for an unauthenticated connection.
        if (YAWT_q_crypto_tp_error(con->crypto)) {
          YAWT_LOG(YAWT_LOG_ERROR, "TRANSPORT_PARAMETER_ERROR: peer connection-ID transport parameters");
          _send_connection_close(con, YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR, 0);
          _record_close(con, YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR, "invalid transport parameters",
                        sizeof("invalid transport parameters") - 1,
                        YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          return YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR;
        }

        _push_crypto_frames(con);

        // Fire once: gated on original_dcid still being set. Avoids
        // re-enqueueing HANDSHAKE_DONE / re-firing on_connected for every
        // post-handshake CRYPTO frame (e.g. NewSessionTicket).
        if (YAWT_q_crypto_is_handshake_complete(con->crypto) && con->original_dcid.len > 0) {
          con->original_dcid.len = 0;

          // Handshake completion, not address validation. §8.1 is recorded
          // earlier — Retry accept, or the first unprotected Handshake packet —
          // and that is what freezes amp_*. The fc_* counters need no transition
          // here either: §4.5/§19.9 meter stream bytes over the connection's
          // whole life, and the seam previously erased stream data that overtook
          // the local completion signal (C_BUGS_ADDRESSED.md #4).

          YAWT_LOG(YAWT_LOG_INFO, "Peer flow control: max_data=%lu, streams_bidi=%lu, streams_uni=%lu",
                    con->peer_fc.max_data, con->peer_fc.max_streams_bidi, con->peer_fc.max_streams_uni);
          if (con->role == YAWT_Q_ROLE_SERVER) {
            YAWT_q_enqueue_frame_handshake_done(con);
          }

          YAWT_Q_EventParam_t param;
          memset(&param, 0, sizeof(param));
          _event_handler(con, YAWT_Q_EVT_CONNECTED, param);
        }
        break;
      }

      case YAWT_Q_FRAME_HANDSHAKE_DONE:
        YAWT_LOG(YAWT_LOG_INFO, "HANDSHAKE_DONE received");
        break;

      case YAWT_Q_FRAME_CONNECTION_CLOSE: {
        YAWT_LOG(YAWT_LOG_INFO, "CONNECTION_CLOSE: error=%lu, frame_type=%lu, reason=%.*s",
                 frame.connection_close.error_code, frame.connection_close.frame_type,
                 (int)frame.connection_close.reason_phrase_len,
                 frame.connection_close.reason_phrase);

        // Record the reason; EVT_CLOSE is emitted once by con_free. Enter the
        // closing state (RFC 9000 §10.2 draining) so _maint_kill reaps it —
        // do not emit here. reason_phrase points into the transient rx buffer;
        // _record_close copies it.
        _record_close(con, frame.connection_close.error_code,
                      (const char *)frame.connection_close.reason_phrase,
                      frame.connection_close.reason_phrase_len,
                      YAWT_Q_STATE_PEER_CLOSE_DRAINING);
        break;
      }

      case YAWT_Q_FRAME_CONNECTION_CLOSE_APP: {
        YAWT_LOG(YAWT_LOG_INFO, "CONNECTION_CLOSE (app): error=%lu",
                 frame.connection_close_app.error_code);

        _record_close(con, frame.connection_close_app.error_code,
                      (const char *)frame.connection_close_app.reason_phrase,
                      frame.connection_close_app.reason_phrase_len,
                      YAWT_Q_STATE_PEER_CLOSE_DRAINING);
        break;
      }

      case YAWT_Q_FRAME_STREAM: {
        // NULL: tombstone, reaped, or allocation failure, so ignore the frame.
        YAWT_Q_StreamUserData_t *sud = NULL;
        if (_stream_rx_open(con, frame.stream.stream_id, YAWT_Q_FRAME_STREAM, &sud) != YAWT_Q_OK)
          break;  // CONNECTION_CLOSE already queued
        if (!sud) break;
        uint64_t end = frame.stream.offset + frame.stream.data_len;

        // RFC 9000 §4.5: Validate data against known final size
        YAWT_Err_t fs_err = _check_final_size(sud, frame.stream.offset, frame.stream.data_len, frame.stream.fin);
        if (fs_err == YAWT_Q_ERR_FINAL_SIZE_ERROR) {
          _send_connection_close(con, YAWT_Q_ERR_FINAL_SIZE_ERROR, YAWT_Q_FRAME_STREAM);
          _record_close(con, YAWT_Q_ERR_FINAL_SIZE_ERROR, "final size error",
                        sizeof("final size error") - 1,
                        YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          break;
        }

        // RFC 9000 §3.5/§4.5: meter the largest offset before deciding whether
        // to deliver or discard. Data after STOP_SENDING still counts toward
        // stream and connection flow control. After FIN/RESET the final size
        // already covers every valid offset, so this is a no-op there.
        if (end > SUD_META(sud)->rx_highest_offset) {
          uint64_t new_bytes = end - SUD_META(sud)->rx_highest_offset;
          SUD_META(sud)->rx_highest_offset = end;
          con->stats.fc_rx_bytes += new_bytes;
        }

        // RFC 9000 §4.1: Hard enforcement - peer MUST NOT exceed advertised limits.
        // This runs before any growth on purpose: growth may double the very
        // limit being compared, which forgave a peer that had just broken it
        // and answered the violation with a larger MAX_DATA / MAX_STREAM_DATA.
        // C_BUGS_ADDRESSED.md #12; tests/test_fc_limits.c holds the order.
        if (SUD_META(sud)->rx_highest_offset > SUD_META(sud)->fc.rx_max_data) {
          YAWT_LOG(YAWT_LOG_ERROR, "FLOW_CONTROL_ERROR: stream %lu exceeded limit (%lu > %lu)",
                   SUD_META(sud)->stream_id, SUD_META(sud)->rx_highest_offset, SUD_META(sud)->fc.rx_max_data);
          _send_connection_close(con, YAWT_Q_ERR_FLOW_CONTROL_ERROR, YAWT_Q_FRAME_STREAM);
          _record_close(con, YAWT_Q_ERR_FLOW_CONTROL_ERROR, "stream flow control violation",
                        sizeof("stream flow control violation") - 1,
                        YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          break;
        }

        if (con->stats.fc_rx_bytes > con->local_fc.max_data) {
          YAWT_LOG(YAWT_LOG_ERROR, "FLOW_CONTROL_ERROR: connection exceeded limit (%lu > %lu)",
                   con->stats.fc_rx_bytes, con->local_fc.max_data);
          _send_connection_close(con, YAWT_Q_ERR_FLOW_CONTROL_ERROR, YAWT_Q_FRAME_STREAM);
          _record_close(con, YAWT_Q_ERR_FLOW_CONTROL_ERROR, "connection flow control violation",
                        sizeof("connection flow control violation") - 1,
                        YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          break;
        }

        // RFC 9000 §4.4/§4.5: ignore data after stream RX is finalized
        // (FIN/RESET_STREAM/STOP_SENDING). STOPPED_SENT data was metered above.
        if (!_stream_should_rx(SUD_META(sud))) {
          if (end > SUD_META(sud)->rx_next_offset) {
            YAWT_LOG(YAWT_LOG_WARN, "Stream %lu: ignoring %lu bytes at offset %lu after RX finalized (rx_next_offset=%lu)",
                     SUD_META(sud)->stream_id, frame.stream.data_len, frame.stream.offset, SUD_META(sud)->rx_next_offset);
          }
          break;
        }

        // Idempotencey: Skip duplicate frames, except FIN with len 0
        if (end <= SUD_META(sud)->rx_next_offset &&
            !(frame.stream.fin && frame.stream.data_len == 0 &&
              frame.stream.offset == SUD_META(sud)->rx_next_offset))
          break;

        // RFC 9000 §2.2: an overlapping retransmit may re-frame data so the frame
        // straddles the delivery cursor (offset < rx_next_offset < end). Trim the
        // already-received prefix so the new suffix starts exactly at rx_next_offset,
        // letting the in-order fast path below deliver it. (end <= rx_next_offset was
        // already discarded above, so skip < data_len here.)
        if (frame.stream.offset < SUD_META(sud)->rx_next_offset) {
          uint64_t skip = SUD_META(sud)->rx_next_offset - frame.stream.offset;
          frame.stream.data     += skip;
          frame.stream.data_len -= skip;
          frame.stream.offset    = SUD_META(sud)->rx_next_offset;
        }

        // Growth is decided after delivery, from how far rx_next_offset moved.
        // Buffering a gap does not move it, so a lost packet cannot grow the window.
        uint64_t delivered_before = SUD_META(sud)->rx_next_offset;

        if (frame.stream.offset == SUD_META(sud)->rx_next_offset) {
          // RFC 9000 §2.2: in-order fast path — deliver directly from frame data (zero-copy into UDP buffer).
          YAWT_LOG(YAWT_LOG_DEBUG, "Stream %lu: delivered %lu bytes at offset %lu",
                    SUD_META(sud)->stream_id, frame.stream.data_len, frame.stream.offset);
          SUD_META(sud)->rx_next_offset = end;
          if (frame.stream.fin) {
            SUD_META(sud)->state |= YAWT_Q_STREAM_FIN_RECEIVED;
            YAWT_LOG(YAWT_LOG_INFO, "Stream %lu: RX finalized (FIN received at offset %lu)",
                     SUD_META(sud)->stream_id, end);
          }

          YAWT_Q_EventParam_t param;
          param.P_EVT_STREAM.frame = &frame.stream;
          param.P_EVT_STREAM.stream_ud = sud;
          _event_handler(con, YAWT_Q_EVT_STREAM, param);
          goto RXDRAIN; //drain any buffered frames now that gap is filled

        } else {
          // RFC 9000 §21.7: stream fragmentation attack mitigation.
          // We already ACKed these packets, so we cannot simply drop frames — the peer
          // will not retransmit. The item is the frame header plus the payload bytes,
          // not a fixed slot. Credit is a different meter: fc_rx_bytes /
          // rx_highest_offset, each offset once.
          if (frame.stream.data_len > YAWT_Q_MAX_RX_PKT_SIZE) {
            YAWT_LOG(YAWT_LOG_ERROR,
                     "Stream %lu: RX reorder frame of %lu bytes exceeds %u, closing connection",
                     SUD_META(sud)->stream_id, frame.stream.data_len, YAWT_Q_MAX_RX_PKT_SIZE);
            _send_connection_close(con, YAWT_Q_ERR_PROTOCOL_VIOLATION, YAWT_Q_FRAME_STREAM);
            _record_close(con, YAWT_Q_ERR_PROTOCOL_VIOLATION, "stream rx reorder frame too large",
                          sizeof("stream rx reorder frame too large") - 1,
                          YAWT_Q_STATE_SELF_CLOSE_CLOSING);
            return YAWT_Q_ERR_INVALID_PACKET;
          }

          uint64_t cap = YAWT_q_security_get()->max_conn_rx_buffer_bytes;
          size_t buffered = ANB_slab_size(con->stream_rx);
          size_t incoming = sizeof(YAWT_Q_Frame_Stream_t) + (size_t)frame.stream.data_len;
          // alloc pads; one admit can pass the cap by < max_align. Fine: DDoS bound, not cumulative.
          if (cap > 0 && buffered + incoming > cap) {
            YAWT_LOG(YAWT_LOG_ERROR, "Stream %lu: RX reorder buffer exceeded (%zu + %zu > %lu), closing connection",
                     SUD_META(sud)->stream_id, buffered, incoming, cap);
            _send_connection_close(con, YAWT_Q_ERR_PROTOCOL_VIOLATION, YAWT_Q_FRAME_STREAM);
            _record_close(con, YAWT_Q_ERR_PROTOCOL_VIOLATION, "stream rx reorder buffer exceeded",
                          sizeof("stream rx reorder buffer exceeded") - 1,
                          YAWT_Q_STATE_SELF_CLOSE_CLOSING);
            return YAWT_Q_ERR_INVALID_PACKET;
          }

          // RFC 9000 §2.2: out-of-order data must be buffered to fulfill the ordered
          // byte stream contract. Copy into slab for later reassembly by _drain_stream_rx().
          YAWT_LOG(YAWT_LOG_INFO, "Stream %lu: buffering %lu bytes at offset %lu (expected %lu)",
                    SUD_META(sud)->stream_id, frame.stream.data_len, frame.stream.offset, SUD_META(sud)->rx_next_offset);

          uint8_t *slot = ANB_slab_alloc_item(con->stream_rx, incoming);
          if (slot) {
            YAWT_Q_Frame_Stream_t *hdr = (YAWT_Q_Frame_Stream_t *)slot;
            *hdr = frame.stream;
            hdr->data = NULL;
            if (frame.stream.data_len > 0) {
              if (!frame.stream.data) return YAWT_Q_ERR_INVALID_PACKET;
              memcpy(slot + sizeof(*hdr), frame.stream.data, (size_t)frame.stream.data_len);
            }
            con->stats.rx_ooo_stream_frames++;
            goto RXDRAIN;
          }
        }
        RXDRAIN:
        {
          YAWT_Err_t drain_err = _drain_stream_rx(con, sud);
          if (drain_err == YAWT_Q_ERR_FINAL_SIZE_ERROR) {
            _send_connection_close(con, YAWT_Q_ERR_FINAL_SIZE_ERROR, YAWT_Q_FRAME_STREAM);
            _record_close(con, YAWT_Q_ERR_FINAL_SIZE_ERROR, "final size error in buffered data",
                          sizeof("final size error in buffered data") - 1,
                          YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          }
          // Grow only if this frame delivered something. A gap does not move
          // rx_next_offset, so it leaves the window alone (C_BUGS_ADDRESSED.md #11).
          if (SUD_META(sud)->rx_next_offset > delivered_before) {
            _preemptive_fc_stream_rx_limit_check(con, sud);
            _preemptive_fc_conn_rx_limit_check(con);
          }
        }
        break;
      }

      case YAWT_Q_FRAME_MAX_DATA:
        con->stats.max_data_rx++;
        if (frame.max_data.max_data > con->peer_fc.max_data) {
          con->peer_fc.max_data = frame.max_data.max_data;
          con->data_blocked = false;
          if (_fc_tx_alert_needs_rearm(con->peer_fc.max_data, con->stats.fc_tx_bytes)) {
            con->tx_threshold_sent = false;
          }
          YAWT_LOG(YAWT_LOG_INFO, "MAX_DATA updated to %lu", con->peer_fc.max_data);
        }
        break;
      case YAWT_Q_FRAME_MAX_STREAM_DATA: {
        con->stats.max_stream_data_rx++;
        YAWT_Q_StreamUserData_t *sud = NULL;
        if (_stream_rx_open(con, frame.max_stream_data.stream_id,
                            YAWT_Q_FRAME_MAX_STREAM_DATA, &sud) != YAWT_Q_OK)
          break;  // CONNECTION_CLOSE already queued
        if (!sud) break;
        if (_stream_state_allows_tx(SUD_META(sud)) &&
            frame.max_stream_data.max_stream_data > SUD_META(sud)->fc.tx_max_data) {
          YAWT_Q_Stream_t *m = SUD_META(sud);
          m->fc.tx_max_data = frame.max_stream_data.max_stream_data;
          m->state &= ~YAWT_Q_STREAM_TX_BLOCKED_SENT;
          if (_fc_tx_alert_needs_rearm(m->fc.tx_max_data, m->tx_sent_offset)) {
            m->state &= ~YAWT_Q_STREAM_TX_THRESHOLD_SENT;
          }
          YAWT_LOG(YAWT_LOG_INFO, "MAX_STREAM_DATA stream %lu updated to %lu",
                    frame.max_stream_data.stream_id, m->fc.tx_max_data);
        }
        break;
      }

      case YAWT_Q_FRAME_MAX_STREAMS_BIDI:
        if (frame.max_streams.max_streams > con->peer_fc.max_streams_bidi) {
          con->peer_fc.max_streams_bidi = frame.max_streams.max_streams;
          YAWT_LOG(YAWT_LOG_INFO, "MAX_STREAMS_BIDI updated to %lu", con->peer_fc.max_streams_bidi);
        }
        break;

      case YAWT_Q_FRAME_MAX_STREAMS_UNI:
        if (frame.max_streams.max_streams > con->peer_fc.max_streams_uni) {
          con->peer_fc.max_streams_uni = frame.max_streams.max_streams;
          YAWT_LOG(YAWT_LOG_INFO, "MAX_STREAMS_UNI updated to %lu", con->peer_fc.max_streams_uni);
        }
        break;

      case YAWT_Q_FRAME_NEW_CONNECTION_ID:
        // TODO connection migration: implement CID pool for migration support
        YAWT_LOG(YAWT_LOG_WARN, "NEW_CONNECTION_ID received but migration not supported");
        if (frame.new_connection_id.seq_num > con->stats.cid_seq_num) {
          con->stats.cid_seq_num = frame.new_connection_id.seq_num;
        }
        break;

      case YAWT_Q_FRAME_PATH_CHALLENGE:
        YAWT_LOG(YAWT_LOG_INFO, "PATH_CHALLENGE received, echoing PATH_RESPONSE");
        YAWT_q_enqueue_frame_path_response(con, frame.path_challenge.data);
        break;

      case YAWT_Q_FRAME_PATH_RESPONSE:
        YAWT_LOG(YAWT_LOG_INFO, "PATH_RESPONSE received (ignored — no pending challenge)");
        break;

      case YAWT_Q_FRAME_DATAGRAM: {
        YAWT_LOG(YAWT_LOG_DEBUG, "DATAGRAM received, len=%lu", frame.datagram.len);
        YAWT_Q_EventParam_t param;
        param.P_EVT_DATAGRAM.data = frame.datagram.dataptr;
        param.P_EVT_DATAGRAM.len = frame.datagram.len;
        _event_handler(con, YAWT_Q_EVT_DATAGRAM, param);
        break;
      }

      case YAWT_Q_FRAME_RESET_STREAM: {
        YAWT_LOG(YAWT_LOG_INFO, "RESET_STREAM received: stream=%lu, error=%lu, final_size=%lu",
                 frame.reset_stream.stream_id, frame.reset_stream.app_error_code,
                 frame.reset_stream.final_size);
        YAWT_Q_StreamUserData_t *sud = NULL;
        if (_stream_rx_open(con, frame.reset_stream.stream_id,
                            YAWT_Q_FRAME_RESET_STREAM, &sud) != YAWT_Q_OK)
          break;  // CONNECTION_CLOSE already queued
        if (!sud) break;  // tombstone, reaped, or allocation failure
        // RFC 9000 §4.5: the Final Size field fixes the stream's final size.
        // It cannot change once known (a FIN already seen, even if its frame
        // is still buffered behind a gap, counts). A duplicate RESET_STREAM is
        // ignored. (Not STOPPED_SENT: after our STOP_SENDING, this RESET_STREAM
        // is the expected answer, and it finishes RX.)
        if ((SUD_META(sud)->state & YAWT_Q_STREAM_RX_SIZE_KNOWN) &&
            SUD_META(sud)->rx_final_size != frame.reset_stream.final_size) {
          YAWT_LOG(YAWT_LOG_ERROR,
                   "FINAL_SIZE_ERROR: stream %lu RESET_STREAM final size %lu != known %lu",
                   SUD_META(sud)->stream_id, frame.reset_stream.final_size,
                   SUD_META(sud)->rx_final_size);
          _send_connection_close(con, YAWT_Q_ERR_FINAL_SIZE_ERROR, YAWT_Q_FRAME_RESET_STREAM);
          _record_close(con, YAWT_Q_ERR_FINAL_SIZE_ERROR, "conflicting reset final size",
                        sizeof("conflicting reset final size") - 1,
                        YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          break;
        }
        if (SUD_META(sud)->state & YAWT_Q_STREAM_RESET_RECEIVED) {
          YAWT_LOG(YAWT_LOG_INFO, "Stream %lu: ignoring duplicate RESET_STREAM (RX already finalized)",
                   SUD_META(sud)->stream_id);
          break;
        }
        // RFC 9000 §4.5: the final size cannot be smaller than data already
        // received, and it consumes stream and connection flow control credit
        // even though the data is discarded.
        if (frame.reset_stream.final_size < SUD_META(sud)->rx_highest_offset) {
          YAWT_LOG(YAWT_LOG_ERROR,
                   "FINAL_SIZE_ERROR: stream %lu RESET_STREAM final size %lu < received %lu",
                   SUD_META(sud)->stream_id, frame.reset_stream.final_size,
                   SUD_META(sud)->rx_highest_offset);
          _send_connection_close(con, YAWT_Q_ERR_FINAL_SIZE_ERROR, YAWT_Q_FRAME_RESET_STREAM);
          _record_close(con, YAWT_Q_ERR_FINAL_SIZE_ERROR, "reset final size below received",
                        sizeof("reset final size below received") - 1,
                        YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          break;
        }
        if (frame.reset_stream.final_size > SUD_META(sud)->fc.rx_max_data) {
          YAWT_LOG(YAWT_LOG_ERROR,
                   "FLOW_CONTROL_ERROR: stream %lu RESET_STREAM final size %lu > limit %lu",
                   SUD_META(sud)->stream_id, frame.reset_stream.final_size,
                   SUD_META(sud)->fc.rx_max_data);
          _send_connection_close(con, YAWT_Q_ERR_FLOW_CONTROL_ERROR, YAWT_Q_FRAME_RESET_STREAM);
          _record_close(con, YAWT_Q_ERR_FLOW_CONTROL_ERROR, "reset stream flow control violation",
                        sizeof("reset stream flow control violation") - 1,
                        YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          break;
        }
        // RFC 9000 §4.5: the final size is the amount of flow-control credit
        // the stream consumed. Charge the gap above the received high-water to
        // the connection hard meter, then make it the stream's RX FC meter.
        {
          uint64_t gap = frame.reset_stream.final_size - SUD_META(sud)->rx_highest_offset;
          uint64_t after = _saturating_add(con->stats.fc_rx_bytes, gap);
          if (after > con->local_fc.max_data) {
            YAWT_LOG(YAWT_LOG_ERROR,
                     "FLOW_CONTROL_ERROR: RESET_STREAM final size %lu takes connection credit to %lu > limit %lu",
                     frame.reset_stream.final_size, after, con->local_fc.max_data);
            _send_connection_close(con, YAWT_Q_ERR_FLOW_CONTROL_ERROR, YAWT_Q_FRAME_RESET_STREAM);
            _record_close(con, YAWT_Q_ERR_FLOW_CONTROL_ERROR, "reset connection flow control violation",
                          sizeof("reset connection flow control violation") - 1,
                          YAWT_Q_STATE_SELF_CLOSE_CLOSING);
            break;
          }
          con->stats.fc_rx_bytes = after;
          SUD_META(sud)->rx_highest_offset = frame.reset_stream.final_size;
        }
        // The buffered gap is thrown away. This stream is terminal from here,
        // so maintain's reorder sweep reclaims it.
        SUD_META(sud)->state |= YAWT_Q_STREAM_RESET_RECEIVED;
        SUD_META(sud)->rx_final_size = frame.reset_stream.final_size;
        SUD_META(sud)->state |= YAWT_Q_STREAM_RX_SIZE_KNOWN;
        YAWT_LOG(YAWT_LOG_INFO, "Stream %lu: RX finalized (RESET_STREAM received)",
                 SUD_META(sud)->stream_id);
        YAWT_Q_EventParam_t param;
        param.P_EVT_STREAM_RESET.stream_id = frame.reset_stream.stream_id;
        param.P_EVT_STREAM_RESET.app_error_code = frame.reset_stream.app_error_code;
        param.P_EVT_STREAM_RESET.final_size = frame.reset_stream.final_size;
        param.P_EVT_STREAM_RESET.stream_ud = sud;
        _event_handler(con, YAWT_Q_EVT_STREAM_RESET, param);
        break;
      }

      case YAWT_Q_FRAME_STOP_SENDING: {
        YAWT_LOG(YAWT_LOG_INFO, "STOP_SENDING received: stream=%lu, error=%lu",
                 frame.stop_sending.stream_id, frame.stop_sending.app_error_code);
        YAWT_Q_StreamUserData_t *sud = NULL;
        if (_stream_rx_open(con, frame.stop_sending.stream_id,
                            YAWT_Q_FRAME_STOP_SENDING, &sud) != YAWT_Q_OK)
          break;  // CONNECTION_CLOSE already queued
        if (!sud) break;  // tombstone, reaped, or allocation failure
        // TX is already reset or stopped; a late STOP_SENDING is a no-op.
        if (SUD_META(sud)->state & (YAWT_Q_STREAM_RESET_SENT | YAWT_Q_STREAM_STOPPED_RECEIVED))
          break;
        YAWT_Q_EventParam_t param;
        param.P_EVT_STREAM_STOP_SENDING.stream_id = frame.stop_sending.stream_id;
        param.P_EVT_STREAM_STOP_SENDING.app_error_code = frame.stop_sending.app_error_code;
        param.P_EVT_STREAM_STOP_SENDING.stream_ud = sud;
        _event_handler(con, YAWT_Q_EVT_STREAM_STOP_SENDING, param);
        // RFC 9000 §3.5: answer STOP_SENDING with RESET_STREAM. If the app
        // already finished TX, reset_stream rejects the call (no RESET after
        // FIN); that is the expected no-op. Either way no further sends are
        // allowed.
        YAWT_q_con_reset_stream(con, frame.stop_sending.stream_id, 0);
        SUD_META(sud)->state |= YAWT_Q_STREAM_STOPPED_RECEIVED;
        break;
      }

      case YAWT_Q_FRAME_DATA_BLOCKED:
        YAWT_LOG(YAWT_LOG_INFO, "DATA_BLOCKED received: max_data=%lu",
                 frame.data_blocked.max_data);
        {
          // Peer is blocked on our advertised receive limit, so this is an RX
          // event: report our own limit and receive counters, not our send
          // progress. We shouldn't normally hit this because we proactively
          // update limits at threshold, but if we do, auto-adjust to unblock
          // the peer.
          YAWT_Q_FlowControlInfo_t info = {
            .type = YAWT_Q_FC_CONN_RX,
            .stream_id = 0,
            .current_limit = con->local_fc.max_data,
            .consumed = con->stats.fc_rx_bytes
          };
          YAWT_Q_EventParam_t param;
          param.P_EVT_FLOW_CONTROL.info = &info;
          _event_handler(con, YAWT_Q_EVT_FLOW_CONTROL, param);

          // Double the peer-reported limit. set_conn_rx_limit clamps the
          // result to delivered + the connection cap, and will not lower.
          _fc_auto_adjust_conn_rx(con, frame.data_blocked.max_data);
        }
        break;

      case YAWT_Q_FRAME_STREAM_DATA_BLOCKED: {
        YAWT_LOG(YAWT_LOG_INFO, "STREAM_DATA_BLOCKED received: stream=%lu, max_stream_data=%lu",
                 frame.stream_data_blocked.stream_id, frame.stream_data_blocked.max_stream_data);
        // RX event: the peer is stopped by OUR advertised per-stream limit,
        // so report our limit and this stream's RX meter, not TX counters.
        YAWT_Q_StreamUserData_t *sud = NULL;
        if (_stream_rx_open(con, frame.stream_data_blocked.stream_id,
                            YAWT_Q_FRAME_STREAM_DATA_BLOCKED, &sud) != YAWT_Q_OK)
          break;  // CONNECTION_CLOSE already queued
        if (!sud) break;  // tombstone, reaped, or allocation failure
        if (!_stream_should_rx(SUD_META(sud))) break;  // RX half already terminal
        uint64_t consumed = SUD_META(sud)->rx_highest_offset;
        YAWT_Q_FlowControlInfo_t info = {
          .type = YAWT_Q_FC_STREAM_RX,
          .stream_id = frame.stream_data_blocked.stream_id,
          .current_limit = SUD_META(sud)->fc.rx_max_data,
          .consumed = consumed
        };
        YAWT_Q_EventParam_t param;
        param.P_EVT_FLOW_CONTROL.info = &info;
        param.P_EVT_FLOW_CONTROL.stream_ud = sud;
        _event_handler(con, YAWT_Q_EVT_FLOW_CONTROL, param);

        // Double the peer-reported limit. set_stream_rx_limit clamps the
        // result to delivered + the stream cap, and will not lower.
        _fc_auto_adjust_stream_rx(con, frame.stream_data_blocked.stream_id,
                                  frame.stream_data_blocked.max_stream_data);
        break;
      }

      case YAWT_Q_FRAME_NEW_TOKEN:
        // RFC 9000 §19.7: only a server sends NEW_TOKEN. As a client we have no
        // resumption store for the token (no session reuse in this tree), so it
        // is consumed and dropped.
        if (con->role == YAWT_Q_ROLE_SERVER) {
          YAWT_LOG(YAWT_LOG_WARN, "PROTOCOL_VIOLATION: NEW_TOKEN from a client");
          _send_connection_close(con, YAWT_Q_ERR_PROTOCOL_VIOLATION, YAWT_Q_FRAME_NEW_TOKEN);
          _record_close(con, YAWT_Q_ERR_PROTOCOL_VIOLATION, "NEW_TOKEN sent by client",
                        sizeof("NEW_TOKEN sent by client") - 1,
                        YAWT_Q_STATE_SELF_CLOSE_CLOSING);
          return YAWT_Q_ERR_PROTOCOL_VIOLATION;
        }
        YAWT_LOG(YAWT_LOG_INFO, "NEW_TOKEN received: len=%lu (ignored)",
                 frame.new_token.token_len);
        break;

      case YAWT_Q_FRAME_STREAMS_BLOCKED_BIDI:
      case YAWT_Q_FRAME_STREAMS_BLOCKED_UNI:
        // RFC 9000 §19.14: informational only. MAX_STREAMS is sent by
        // _maint_retire_streams as streams are freed.
        YAWT_LOG(YAWT_LOG_INFO, "STREAMS_BLOCKED(%s) received: max_streams=%lu",
                 frame.type == YAWT_Q_FRAME_STREAMS_BLOCKED_BIDI ? "bidi" : "uni",
                 frame.streams_blocked.max_streams);
        break;

      case YAWT_Q_FRAME_RETIRE_CONNECTION_ID:
        // Ignored: YAWT advertises one connection ID and never sends
        // NEW_CONNECTION_ID, so there is no issued-CID pool to retire from.
        // Acting on this needs the CID pool (migration) work, not just the
        // length validation landed for #9.
        YAWT_LOG(YAWT_LOG_INFO, "RETIRE_CONNECTION_ID received: seq=%lu (ignored)",
                 frame.retire_connection_id.seq_num);
        break;

      default:
        // Defensive only: the parser rejects every type it does not know
        // (§12.4 -> FRAME_ENCODING_ERROR, handled at the loop tail below), and
        // each type it does accept has an arm above, so nothing reaches here.
        YAWT_LOG(YAWT_LOG_WARN, "Unhandled frame type: 0x%02lx", (uint64_t)frame.type);
        break;
    }
  }

  if (frc.err != YAWT_Q_OK) {
    YAWT_LOG(YAWT_LOG_ERROR, "Frame parse error: %s (%d)", YAWT_err_str(frc.err), frc.err);
    err = frc.err;
    // YAWT_q_con_rx maps every frame error to PROTOCOL_VIOLATION. Close here with
    // FRAME_ENCODING_ERROR so that later close is a no-op (_is_closing).
    if (frc.err == YAWT_Q_ERR_FRAME_ENCODING_ERROR && !_is_closing(con)) {
      // Reachable from ACK/ACK_ECN range underflow (§19.3.1), an empty
      // NEW_TOKEN (§19.7), and any frame type the parser does not know (§12.4),
      // so report the frame that actually failed. Its numeric type is what
      // §19.19 wants; 0 means the type varint itself was unreadable.
      _send_connection_close(con, YAWT_Q_ERR_FRAME_ENCODING_ERROR, last_type);
      _record_close(con, YAWT_Q_ERR_FRAME_ENCODING_ERROR, "frame encoding error",
                    sizeof("frame encoding error") - 1,
                    YAWT_Q_STATE_SELF_CLOSE_CLOSING);
    }
  }
  // RFC 9000 §12.4: packets with no frames are a protocol violation
  if (frame_count == 0 && err == YAWT_Q_OK) {
    YAWT_LOG(YAWT_LOG_WARN, "PROTOCOL_VIOLATION: empty packet (no frames)");
    err = YAWT_Q_ERR_INVALID_PACKET;
  }
  if (ack_eliciting)
    *ack_eliciting = (err == YAWT_Q_OK && requires_ack);
  return err;
}

// Screaming into the void, padding frames belong in packets
// but some implementations set the len of initial frames to shorter
// than the UDP payload, and pad outside the packet
// I think they are not following spec so I am adding this for compatibility
static bool _rx_skip_padding(YAWT_Q_ReadCursor_t *rc) {
  bool has_padding = false;
  size_t prev = rc->cursor;
  //no valid packet starts with byte 0x00
  while (rc->cursor < rc->len && rc->data[rc->cursor] == 0x00) {
    rc->cursor++;
  }
  if (rc->cursor > prev) {
    has_padding = true;
    YAWT_LOG(YAWT_LOG_DEBUG, "Skipped %zu bytes of padding before packet start", rc->cursor - prev);
  }
  return has_padding;
}

// Stateless Retry: build and send a Retry packet for a fresh, unvalidated Initial.
// Creates no connection, allocates no crypto — this is the whole point of a
// stateless Retry (RFC 9000 §8.1.2). Returns 0 if a Retry went out, negative if
// the datagram should simply be dropped (no RNG / buffer too small).
//
// The advertised Source Connection ID must differ from the client's original
// Destination Connection ID: §17.2.5.1 says a client discards a Retry whose SCID
// equals that DCID. We use the full 20-byte width so the retried Initial's keys
// (derived from this CID) are valid, and so a foreign client never sees a CID
// shorter than its own.
static int _send_retry_packet(const YAWT_Q_Packet_t *pkt, const YAWT_Q_Endpoint_t *ep,
                              const YAWT_Q_PeerAddr_t *peer_addr, double now) {
  YAWT_Q_Cid_t scid;
  scid.len = YAWT_Q_CID_LEN;
  for (int attempt = 0; attempt < 8; attempt++) {
    // 0 is success. A dead RNG must not mint an SCID; the caller logs and drops.
    if (YAWT_q_crypto_random_nonce(scid.id, scid.len) != 0)
      return -1;
    if (scid.len != pkt->dest_cid.len || memcmp(scid.id, pkt->dest_cid.id, scid.len) != 0)
      break;   // differs from odcid: usable
  }
  if (scid.len == pkt->dest_cid.len && memcmp(scid.id, pkt->dest_cid.id, scid.len) == 0)
    return -1;   // pathological collision; drop rather than emit a Retry a client must discard

  YAWT_Q_RetryToken_t tok;
  memset(&tok, 0, sizeof(tok));
  (void)YAWT_q_cid_set(&tok.odcid, pkt->dest_cid.id, pkt->dest_cid.len);   // client's original DCID
  tok.scid = scid;

  uint8_t token[YAWT_Q_DEFAULT_PKT_SIZE];
  size_t token_len = sizeof(token);
  // peer_addr is required by con_rx; an empty address would seal an unbound token.
  if (YAWT_q_crypto_retry_token_seal(&tok, peer_addr->addr, peer_addr->len, now, token, &token_len) < 0)
    return -1;

  YAWT_Q_Packet_t retry;
  memset(&retry, 0, sizeof(retry));
  retry.type = YAWT_Q_PKT_TYPE_RETRY;
  retry.version = pkt->version;
  retry.dest_cid = pkt->src_cid;          /* back to the client's Source Connection ID */
  retry.src_cid = scid;
  retry.extra.retry.odcid = pkt->dest_cid; /* client's original DCID, covered by the tag */
  retry.extra.retry.token = token;
  retry.extra.retry.token_len = token_len;

  uint8_t wire_buf[YAWT_Q_DEFAULT_PKT_SIZE];
  int n = YAWT_q_encode_packet(&retry, NULL, wire_buf, sizeof(wire_buf));
  if (n <= 0) return -1;

  YAWT_Q_EventParam_t param;
  memset(&param, 0, sizeof(param));
  param.P_EVT_TX.buf = wire_buf;
  param.P_EVT_TX.len = (size_t)n;
  param.P_EVT_TX.peer = peer_addr;
  param.P_EVT_TX.endpoint_user_data = ep->user_data;
  _event_handler(NULL, YAWT_Q_EVT_TX, param);
  YAWT_LOG(YAWT_LOG_INFO, "Retry: sent tokenless-address Retry, SCID=%s", YAWT_q_cid_to_hex(&scid));
  return 0;
}

// Stateless CONNECTION_CLOSE(INVALID_TOKEN). The token is one this process
// sealed, but it failed a check (expired, address moved, tampered after
// decrypt). The client has already spent its one Retry and will drop a second
// (§17.2.5.2), so §8.1.2 says tell it now instead of waiting out the handshake.
// No connection is created and there is no closing period: nothing was
// established. Initial keys come from the DCID, which is on the wire; handshake
// keys are not involved. The close is not ack-eliciting, so it is not padded
// to 1200 (§14.1 binds that pad to ack-eliciting server Initials).
// Returns 0 if a packet went out, negative if it could not be built.
static int _send_invalid_token(const YAWT_Q_Packet_t *pkt, const YAWT_Q_Endpoint_t *ep,
                               const YAWT_Q_PeerAddr_t *peer_addr) {
  if (!ep->cred) return -1;   // cannot derive server Initial keys without a credential
  YAWT_Q_FlowControl_t fc;
  memset(&fc, 0, sizeof(fc));
  fc = *YAWT_q_security_get_default_fc();
  // original_dcid/our_cid are only read for transport params, which we never
  // generate on this path; pass the observed CIDs so crypto_init's length guards pass.
  YAWT_Q_Crypto_t *tmp = YAWT_q_crypto_init(YAWT_Q_ROLE_SERVER, ep->cred, &pkt->dest_cid,
                                            &pkt->dest_cid, &fc, &fc, NULL);
  if (!tmp) return -1;
  // Server Initial keys derive from the client's DCID (our advertised Retry CID).
  if (YAWT_q_crypto_derive_initial_keys(tmp, &pkt->dest_cid) < 0) {
    YAWT_q_crypto_free(tmp);
    return -1;
  }

  uint8_t payload[8];
  size_t c = 0;
  payload[c++] = 0x1c;                       // CONNECTION_CLOSE (transport)
  uint64_t n;
  YAWT_q_varint_encode(YAWT_Q_ERR_INVALID_TOKEN, payload + c, sizeof(payload) - c, &n); c += n;
  payload[c++] = 0x00;                       // triggering frame type: none
  payload[c++] = 0x00;                       // reason length: 0

  YAWT_Q_Packet_t out;
  memset(&out, 0, sizeof(out));
  out.type = YAWT_Q_PKT_TYPE_INITIAL;
  out.version = pkt->version;
  out.dest_cid = pkt->src_cid;   // back to the client's SCID
  out.src_cid = pkt->dest_cid;   // our advertised Retry CID, so the client routes it
  out.packet_num = 0;
  out.packet_number_length = 4;
  out.reserved = 0;
  out.payload = payload;
  out.payload_len = c;
  out.extra.initial.omit_min_padding = 1;
  // Token stays empty (server Initials carry none).

  uint8_t wire_buf[YAWT_Q_DEFAULT_PKT_SIZE];
  int wlen = YAWT_q_encode_packet(&out, tmp, wire_buf, sizeof(wire_buf));
  YAWT_q_crypto_free(tmp);
  if (wlen <= 0) return -1;

  YAWT_Q_EventParam_t param;
  memset(&param, 0, sizeof(param));
  param.P_EVT_TX.buf = wire_buf;
  param.P_EVT_TX.len = (size_t)wlen;
  param.P_EVT_TX.peer = peer_addr;
  param.P_EVT_TX.endpoint_user_data = ep->user_data;
  _event_handler(NULL, YAWT_Q_EVT_TX, param);
  YAWT_LOG(YAWT_LOG_INFO, "Retry: sent INVALID_TOKEN, CID=%s", YAWT_q_cid_to_hex(&pkt->dest_cid));
  return 0;
}

// Client-side response to an accepted Retry packet (RFC 9000 §17.2.5.2/.3).
// retransmit_client_hello_after_retry is the tricky part: the ClientHello bytes
// are already queued in tx_buffer and marked sent, so we clear their send state
// rather than regenerate them — calling GnuTLS again would produce different
// bytes (fresh randomness) and break the "same cryptographic handshake message"
// rule. The packet number is NOT reset; the next Initial simply continues.
static void _handle_client_retry(YAWT_Q_Context_t *con, const YAWT_Q_Packet_t *pkt,
                                 size_t pkt_len, double now) {
  // One Retry per connection attempt; ignore any later one. con->retry_token is
  // the "already processed a Retry" marker.
  if (con->retry_token) {
    YAWT_LOG(YAWT_LOG_INFO, "Client: discarding duplicate Retry");
    return;
  }
  // §17.2.5.2: a Retry arriving after a server Initial was processed must be
  // discarded too, or an on-path attacker could redirect the Destination
  // Connection ID mid-handshake. The recorded peer Initial SCID is set only
  // when a server Initial is unprotected and processed.
  if (YAWT_q_crypto_peer_initial_scid_seen(con->crypto)) {
    YAWT_LOG(YAWT_LOG_INFO, "Client: discarding Retry received after a server Initial");
    return;
  }
  if (pkt->version != con->version) {
    YAWT_LOG(YAWT_LOG_WARN, "Client: discarding Retry with version 0x%08x", pkt->version);
    return;
  }
  // §17.2.5.2: discard if the Retry SCID equals the DCID we originally sent, or
  // if the token/integrity are unusable. odcid is our chosen first-Initial DCID.
  if (pkt->src_cid.len == con->original_dcid.len &&
      memcmp(pkt->src_cid.id, con->original_dcid.id, pkt->src_cid.len) == 0) {
    YAWT_LOG(YAWT_LOG_WARN, "Client: discarding Retry whose SCID equals our DCID");
    return;
  }
  if (!YAWT_q_crypto_retry_integrity_ok(&con->original_dcid, pkt->raw, pkt_len)) {
    YAWT_LOG(YAWT_LOG_WARN, "Client: discarding Retry with bad integrity tag");
    return;
  }
  if (pkt->extra.retry.token_len == 0) return;   // parser already rejects; belt and braces

  // Adopt the Retry SCID as our Destination Connection ID and keep it; store the
  // token to echo on every subsequent Initial; re-derive Initial keys from the
  // new DCID (RFC 9001 §5.2 — the post-Retry DCID is server-chosen).
  // Allocate and derive keys BEFORE mutating connection state so a failure
  // cannot leave peer_cid / used_retry half-updated under the old keys.
  uint8_t *tok_copy = malloc(pkt->extra.retry.token_len);
  if (!tok_copy) return;
  if (YAWT_q_crypto_derive_initial_keys(con->crypto, &pkt->src_cid) < 0) {
    YAWT_LOG(YAWT_LOG_ERROR, "Client: failed to re-derive Initial keys after Retry");
    free(tok_copy);
    return;
  }
  memcpy(tok_copy, pkt->extra.retry.token, pkt->extra.retry.token_len);
  con->retry_token = tok_copy;
  con->retry_token_len = pkt->extra.retry.token_len;

  (void)YAWT_q_cid_set(&con->peer_cid, pkt->src_cid.id, pkt->src_cid.len);
  YAWT_q_crypto_set_retry(con->crypto, &pkt->src_cid);

  // RFC 9000 §8.1: a Retry whose integrity tag checks out proves the server
  // received our first Initial. §8.1's amplification limit binds only servers;
  // the flag is kept for the planned path-validation work. Set before the
  // resent Initial is drained.
  con->state |= YAWT_Q_STATE_ADDR_VALIDATED;

  // Re-arm the already-queued ClientHello for resend under the new keys.
  ANB_SlabIter_t iter = {0};
  size_t item_size;
  uint8_t *item;
  while ((item = ANB_slab_peek_item_iter(con->tx_buffer, &iter, &item_size)) != NULL) {
    YAWT_Q_WireFrame_t *f = NULL;
    if (!YAWT_q_wire_item(item, item_size, &f, NULL)) continue;
    if (f->level == YAWT_Q_LEVEL_INITIAL && f->type == YAWT_Q_FRAME_CRYPTO) {
      f->last_sent = 0;
      f->retransmit_count = 0;
      con->tx_level_dirty[YAWT_Q_LEVEL_INITIAL] = true;
    }
  }
  YAWT_LOG(YAWT_LOG_INFO, "Client: Retry accepted, address validated, resending Initial to CID=%s",
           YAWT_q_cid_to_hex(&con->peer_cid));
  _drain_tx(con, now);
}

// Record an accepted, ack-eliciting PN on the connection's level slot.
// A full slot is turned into ACK frames in tx_buffer (not sent) so the number
// is not dropped. Encode failure is the only way a slot stays full; that PN
// cannot be represented either, so it is dropped rather than overflowing.
static void _ackbuf_push(YAWT_Q_Context_t *con, uint8_t level, uint64_t pn) {
  if (level >= 4) return;
  YAWT_Q_ACKBuf_t *b = &con->ackbuf[level];
  if (b->num_pkts >= YAWT_Q_MAX_BUFFER_ACK) {
    YAWT_q_enqueue_frame_ack(con);
    if (b->num_pkts >= YAWT_Q_MAX_BUFFER_ACK) {
      YAWT_LOG(YAWT_LOG_ERROR, "ACK slot full; dropping PN %llu",
               (unsigned long long)pn);
      return;
    }
  }
  b->pktnums[b->num_pkts++] = pn;
}

// Non-held receive drains at the end of the datagram, not after each packet.
// A datagram is one connection in practice. If a later packet belongs to a
// different connection, flush the previous one now — the caller only drains
// the last. flush_out NULL is the held path: record, do not send.
static void _note_flush(YAWT_Q_Context_t **flush_out, YAWT_Q_Context_t *con, double now) {
  if (!flush_out || !con) return;
  if (*flush_out && *flush_out != con)
    YAWT_q_con_flush_tx(*flush_out, now);
  *flush_out = con;
}

// flush_out is set by the caller to NULL. Non-NULL means "drain before return":
// this writes the connection to flush, and flushes an earlier one if the
// datagram changes connection. NULL means hold: ACKs stay on con->ackbuf[].
static YAWT_Err_t _con_rx(const YAWT_Q_Endpoint_t *ep, uint8_t *data, size_t len,
                          const YAWT_Q_PeerAddr_t *peer_addr, double now,
                          YAWT_Q_Context_t **flush_out) {
  if (!ep || (ep->role != YAWT_Q_ROLE_CLIENT && ep->role != YAWT_Q_ROLE_SERVER)) {
    YAWT_LOG(YAWT_LOG_ERROR, "con_rx: valid endpoint (client or server) is required; dropping datagram");
    return YAWT_Q_ERR_INVALID_PARAM;
  }
  // Retry tokens are bound to the source address (RFC 9000 §8.1.4), and EVT_TX
  // hands this pointer to the app for sendto. An empty address would seal an
  // unbound token.
  if (!peer_addr || !peer_addr->addr || peer_addr->len == 0) {
    YAWT_LOG(YAWT_LOG_ERROR, "con_rx: peer_addr with a non-empty address is required; dropping datagram");
    return YAWT_Q_ERR_INVALID_PARAM;
  }
  if (!data && len > 0) {
    YAWT_LOG(YAWT_LOG_ERROR, "con_rx: data is NULL with len %zu; dropping datagram", len);
    return YAWT_Q_ERR_INVALID_PARAM;
  }
  // RFC 9000 §18.2: a datagram larger than the UDP payload we accept is not
  // processed. §14: the size is unauthenticated, so discard and do not close.
  if (len > YAWT_Q_MAX_RX_PKT_SIZE) {
    YAWT_LOG(YAWT_LOG_WARN,
             "discarding datagram larger than %u bytes (%zu)",
             YAWT_Q_MAX_RX_PKT_SIZE, len);
    return YAWT_Q_OK;
  }
  YAWT_corpus_emit(1, data, len);
  YAWT_Q_ReadCursor_t rc = { .data = data, .len = len, .cursor = 0, .err = YAWT_Q_OK };
  YAWT_LOG(YAWT_LOG_DEBUG, "Received datagram, processing");
  while (rc.cursor < rc.len && rc.err == YAWT_Q_OK) {
    YAWT_LOG(YAWT_LOG_DEBUG, "Cursor at %zu of %zu bytes pre pkt parse", rc.cursor, rc.len); 
    size_t prev = rc.cursor;

    if (_rx_skip_padding(&rc)) continue;

    YAWT_Q_Packet_t pkt;
    YAWT_q_parse_packet(&rc, &pkt);
    if (rc.err != YAWT_Q_OK || rc.cursor == prev) break;
    YAWT_LOG(YAWT_LOG_DEBUG, "Cursor at %zu of %zu bytes post pkt parse", rc.cursor, rc.len);

    // RFC 9000 §10.3: discard packets smaller than 21 bytes
    size_t pkt_len = rc.cursor - prev;
    if (pkt_len < 21) {
      YAWT_LOG(YAWT_LOG_WARN, "discarding packet < 21 bytes (%zu)", pkt_len);
      continue;
    }

    // RFC 9000 §14.1: a server discards an Initial carried in a UDP datagram
    // smaller than 1200 bytes. The limit is the datagram size, not this
    // packet's offset — a leading padding byte must not exempt it. The size
    // is unauthenticated (§14), so discard the datagram and do not close.
    // A client does not apply this rule.
    if (ep->role == YAWT_Q_ROLE_SERVER && pkt.type == YAWT_Q_PKT_TYPE_INITIAL && len < 1200) {
      YAWT_LOG(YAWT_LOG_WARN, "discarding Initial in datagram < 1200 bytes (%zu)", len);
      return YAWT_Q_OK;
    }
    YAWT_LOG(YAWT_LOG_DEBUG, "packet %s (consumed %zu bytes)", _pkt_type_name(pkt.type), rc.cursor - prev);

    YAWT_Q_Context_t *con = YAWT_q_con_find_by_cid(&pkt.dest_cid);
    if (con && con->role != ep->role) {
      // Avoid cross dispatch between client\server in single process
      // Supported, but user should route RX with the appropriate sockets
      YAWT_LOG(YAWT_LOG_WARN, "discarding packet for %s CID=%s on a %s endpoint",
               con->role == YAWT_Q_ROLE_SERVER ? "server" : "client",
               YAWT_q_cid_to_hex(&pkt.dest_cid),
               ep->role == YAWT_Q_ROLE_SERVER ? "server" : "client");
      continue;
    }

    // First Initial from a new client — create connection (server endpoints only).
    // A client socket receiving an Initial with an unknown DCID must discard it,
    // not act as a Retry server or spawn server connections.
    if (!con && ep->role == YAWT_Q_ROLE_SERVER && pkt.type == YAWT_Q_PKT_TYPE_INITIAL) {
      // Server Retry gate (RFC 9000 §8.1.2).
      YAWT_Q_RetryToken_t rtok;
      YAWT_Q_RetryToken_Result_t rr = YAWT_q_crypto_retry_token_open(
          pkt.extra.initial.token, (size_t)pkt.extra.initial.token_len,
          peer_addr->addr, peer_addr->len, &pkt.dest_cid, now, &rtok);

      if (rr == YAWT_Q_RETRY_TOKEN_VALID) {
        // Address proven by the echoed token, and open() has already confirmed this
        // packet is addressed to the SCID the token advertised. Create the
        // connection with that CID, and record the client's ORIGINAL DCID from
        // the token for transport parameter validation.
        YAWT_Q_Con_Create_Info_t info;
        memset(&info, 0, sizeof(info));
        info.is_server = 1;
        info.cred = ep->cred;
        info.endpoint_user_data = ep->user_data;
        // peer_cid stays empty until this Initial unprotects. The SCID is
        // cleartext and is AEAD additional data; committing it here would pin
        // a header whose tag never verified, and the real retransmission
        // would then be discarded (§7.2).
        (void)YAWT_q_cid_set(&info.original_dcid, rtok.odcid.id, rtok.odcid.len);
        info.local_cid = rtok.scid;
        info.peer_addr = *peer_addr;
        con = YAWT_q_con_create(&info, now);
        if (!con) {
          YAWT_LOG(YAWT_LOG_ERROR, "Failed to create retried connection for CID=%s",
                   YAWT_q_cid_to_hex(&pkt.dest_cid));
          continue;
        }
        con->version = pkt.version;
        // RFC 9000 §8.1.2: the echoed token proves this address received the
        // Retry. The connection is born address-validated, so no flight is
        // ever sent to an unvalidated peer (§8.1). Set before decrypt and
        // _drain_tx. Handshake-frame retirement is gated on handshake
        // completion, not on this flag.
        con->state |= YAWT_Q_STATE_ADDR_VALIDATED;
        YAWT_q_crypto_set_retry(con->crypto, &rtok.scid);
        YAWT_LOG(YAWT_LOG_INFO, "Retry accepted: CID=%s address validated",
                 YAWT_q_cid_to_hex(&con->cid));
      } else if (rr == YAWT_Q_RETRY_TOKEN_INVALID) {
        // Ours, but expired / address-moved / tampered. A second Retry would
        // be dropped. One INVALID_TOKEN Initial, then stop: no connection, and
        // walking the rest of the datagram would emit another close per packet.
        if (_send_invalid_token(&pkt, ep, peer_addr) < 0) {
          YAWT_LOG(YAWT_LOG_ERROR,
                   "INVALID_TOKEN close could not be sent; dropping Initial CID=%s",
                   YAWT_q_cid_to_hex(&pkt.dest_cid));
        }
        return YAWT_Q_OK;
      } else {
        // RFC 9000 §7.2: the client's first Initial DCID MUST be at least 8
        // bytes. Discard shorter DCIDs instead of minting a Retry token with
        // an illegal (or 0-length) odcid.
        if (pkt.dest_cid.len < 8) {
          YAWT_LOG(YAWT_LOG_WARN, "discarding Initial with DCID < 8 bytes (%u)", pkt.dest_cid.len);
          return YAWT_Q_OK;
        }
        // EMPTY (no token) or OTHER (foreign/NEW_TOKEN token): the address is
        // unproven. A v1 client must accept one Retry (§17.2.5.2), so do not
        // create a connection and do not answer with anything else. Accepting
        // here would send a handshake flight to a spoofable address. A Retry
        // that cannot be minted is dropped; the client retransmits, and a
        // later Initial still works if the failure was transient.
        // §17.2.5.1: at most one Retry per UDP datagram. return, not continue:
        // there is no connection, and the rest of this datagram is not another
        // client's packet.
        if (_send_retry_packet(&pkt, ep, peer_addr, now) < 0) {
          YAWT_LOG(YAWT_LOG_ERROR,
                   "Retry required but could not be sent; dropping Initial CID=%s",
                   YAWT_q_cid_to_hex(&pkt.dest_cid));
        }
        return YAWT_Q_OK;
      }
    }

    if (!con) {
      YAWT_LOG(YAWT_LOG_ERROR, "Failed to create connection for CID=%s", YAWT_q_cid_to_hex(&pkt.dest_cid));
      continue;
    }

    // RFC 9000 §10.2: handle closing/draining states
    if (con->state & YAWT_Q_STATE_PEER_CLOSE_DRAINING) {
      YAWT_LOG(YAWT_LOG_INFO, "draining: dropping packet");
      continue;
    }
    if (con->state & YAWT_Q_STATE_SELF_CLOSE_CLOSING) {
      con->closing_rx_count++;
      // RFC 9000 §10.2.1: exponential backoff on closing-state responses.
      // Respond at packet counts that are powers of 2 (1, 2, 4, 8, 16, ...).
      if ((con->closing_rx_count & (con->closing_rx_count - 1)) != 0) {
        YAWT_LOG(YAWT_LOG_INFO, "closing: rate-limited, dropping packet");
        continue;
      }
      YAWT_LOG(YAWT_LOG_INFO, "closing: responding with CONNECTION_CLOSE");
      _send_connection_close(con, con->close_code, 0);
      _drain_tx(con, now);
      continue;
    }

    // Client Retry handling (RFC 9000 §17.2.5.2). A Retry carries no packet
    // number and is not encrypted, so it must be intercepted before the level /
    // decrypt path (pkt_type_to_level would map it to the application space and
    // the unprotect would fail). Handled only by a client that has not yet spent
    // its one Retry.
    if (pkt.type == YAWT_Q_PKT_TYPE_RETRY) {
      if (con->role != YAWT_Q_ROLE_CLIENT) continue;   // a server receiving Retry: ignore
      size_t retry_len = rc.cursor - prev;
      _handle_client_retry(con, &pkt, retry_len, now);
      continue;
    }

    // RFC 9000 §7.2: the Source Connection ID is cleartext. Once the first
    // Initial's SCID has been recorded — only after that packet unprotects —
    // a later packet with a different SCID is discarded. Before unprotect, so
    // a discarded packet cannot refresh the idle timer or mark the address
    // validated. A client discards any subsequent long-header packet; a server
    // discards a subsequent Initial. 1-RTT has no SCID. Neither side closes.
    if (YAWT_q_crypto_peer_initial_scid_differs(con->crypto, &pkt.src_cid) &&
        ((con->role == YAWT_Q_ROLE_CLIENT &&
          (pkt.type == YAWT_Q_PKT_TYPE_INITIAL ||
           pkt.type == YAWT_Q_PKT_TYPE_HANDSHAKE ||
           pkt.type == YAWT_Q_PKT_TYPE_0RTT)) ||
         (con->role == YAWT_Q_ROLE_SERVER &&
          pkt.type == YAWT_Q_PKT_TYPE_INITIAL))) {
      YAWT_LOG(YAWT_LOG_INFO, "discarding packet with a different Source Connection ID");
      continue;
    }

    YAWT_Q_Encryption_Level_t level = YAWT_q_pkt_type_to_level(pkt.type);
    int lvl_key_avail = YAWT_q_crypto_key_level_available(con->crypto, level);

    // For Initial packets: derive keys from DCID if not done yet
    if (level == YAWT_Q_LEVEL_INITIAL && !lvl_key_avail) {
      int ret = YAWT_q_crypto_derive_initial_keys(con->crypto, &pkt.dest_cid);  //RFC 9001 §5.2 - the dest cid in initial packet is randomly generated by remote party
      if (ret < 0) {
        YAWT_LOG(YAWT_LOG_ERROR, "Failed to derive initial keys for CID=%s: %d",
                  YAWT_q_cid_to_hex(&pkt.dest_cid), ret);
        break;
      }
      YAWT_LOG(YAWT_LOG_INFO, "Derived initial keys for CID=%s from DCID (%u bytes)",
                YAWT_q_cid_to_hex(&pkt.dest_cid), pkt.dest_cid.len);

      lvl_key_avail = YAWT_q_crypto_key_level_available(con->crypto, level);
    }
    
    if (!lvl_key_avail) {
      YAWT_LOG(YAWT_LOG_WARN, "no keys for level %d, skipping decrypt", level);
      continue;
    }

    // Largest PN received so far in this space — needed to reconstruct the full
    // packet number (RFC 9000 Appendix A) that the AEAD nonce is built from.
    uint64_t largest_pn = con->stats.next_pkt_num_rx[level] > 0 ? con->stats.next_pkt_num_rx[level] - 1 : 0;

    int ret = YAWT_q_crypto_unprotect_packet(&pkt, con->crypto, largest_pn);
    if (ret < 0) continue;

    // RFC 9000 §17.2 / §17.3.1 specifies closing with PROTOCOL_VIOLATION if
    // the unmasked reserved bits are non-zero. Deliberately not enforced here:
    // a non-compliant peer setting reserved bits does not hurt us, and ignoring
    // them avoids closing on an otherwise valid packet.

    con->stats.last_rx = now;

    // RFC 9000 §8.1: successfully processing a Handshake packet validates the
    // peer address. A server connection is only created from a valid Retry
    // token, which has already set the flag. This is the proof for a client
    // that never accepted a Retry.
    if (pkt.type == YAWT_Q_PKT_TYPE_HANDSHAKE &&
        !(con->state & YAWT_Q_STATE_ADDR_VALIDATED)) {
      con->state |= YAWT_Q_STATE_ADDR_VALIDATED;
      YAWT_LOG(YAWT_LOG_INFO, "Address validated by Handshake packet: CID=%s",
               YAWT_q_cid_to_hex(&con->cid));
    }

    // RFC 9000 §7.2: the first unprotected Initial names the Destination
    // Connection ID we send to, including a zero-length SCID (§5.1, §7.3).
    // Recorded only after AEAD succeeds — the SCID is additional data, so a
    // failed tag must not pin it. A later mismatch was discarded above, before
    // unprotect, and did not close. Initial keys stay derived from the DCID
    // already in use; our own Source Connection ID does not change.
    // YAWT_q_con_update_peer_cid rejects len 0; that is a later-update API,
    // not this handshake adoption.
    if (pkt.type == YAWT_Q_PKT_TYPE_INITIAL &&
        !YAWT_q_crypto_peer_initial_scid_seen(con->crypto)) {
      YAWT_q_crypto_note_peer_initial_scid(con->crypto, &pkt.src_cid);
      if (con->peer_cid.len != pkt.src_cid.len ||
          (pkt.src_cid.len != 0 &&
           memcmp(con->peer_cid.id, pkt.src_cid.id, pkt.src_cid.len) != 0)) {
        (void)YAWT_q_cid_set(&con->peer_cid, pkt.src_cid.id, pkt.src_cid.len);
        YAWT_LOG(YAWT_LOG_INFO, "updated peer CID to first Initial SCID=%s",
                 YAWT_q_cid_to_hex(&con->peer_cid));
      }
    }

    // pkt.packet_num already holds the full reconstructed PN (done in unprotect).
    uint64_t full_pn = pkt.packet_num;


    // RFC 9000 §12.3: "A receiver MUST discard a newly unprotected packet unless it is
    // certain that it has not processed another packet with the same packet number."
    // A 128-PN sliding-window bitmap tracks recently-seen PNs, so a reorder we have not
    // processed is accepted (and recorded for ACK below, sparing the peer a retransmit)
    // while true duplicates and PNs below the window are discarded and not recorded.
    // QUIC frames are idempotent by mandate, and stream data is reassembled by offset,
    // so processing PNs out of order is safe. flush ranges only recorded
    // numbers; a gap is a separate ACK, never a hole claimed as received.
    if (YAWT_q_pn_duplicate_window_check(&con->stats.rx_pn_win_a[level],
                               &con->stats.rx_pn_win_b[level],
                               &con->stats.rx_pn_win_base[level], full_pn)) {
      con->stats.rx_dup_pkts++;
      YAWT_LOG(YAWT_LOG_INFO, "discarding duplicate/old PN %lu (win base %lu) at level %d",
               full_pn, con->stats.rx_pn_win_base[level], level);
      continue;
    }

    // A fresh PN below the high-water is a genuine reorder: the replay window
    // accepted it, so it will be processed. Count it before the high-water moves.
    if (full_pn < con->stats.next_pkt_num_rx[level])
      con->stats.rx_ooo_pkts++;

    // Keep the high-water mark for PN reconstruction (RFC 9000 App. A); only advances.
    // RFC 9000 §17.4: the spin bit moves only when this 1-RTT packet raises that
    // mark. A reorder inside the window does not. No sample is taken.
    if (full_pn >= con->stats.next_pkt_num_rx[level]) {
      con->stats.next_pkt_num_rx[level] = full_pn + 1;
      if (pkt.type == YAWT_Q_PKT_TYPE_1RTT)
        con->spin_bit = YAWT_q_spin_on_rx(con->role, pkt.extra.one_rtt.spin_bit);
    }


   YAWT_LOG(YAWT_LOG_DEBUG, "rx pkt type: %u len:%i payload: %s",pkt.type,(int)pkt.payload_len,
    YAWT_q_blob_to_hex(pkt.payload, pkt.payload_len));

    // Parse frames from decrypted payload
    // The frame errors still reaching here all map to PROTOCOL_VIOLATION: a
    // frame in a packet type where it is not permitted (§12.4 MUST), a packet
    // with no frames (§12.4 MUST), a truncated frame body (the spec names no
    // code for that; it stays a framing error), or an illegal-length CID in
    // NEW_CONNECTION_ID (§5.1; the peer proved its keys, so closing is safe).
    // FRAME_ENCODING_ERROR never arrives, because _handle_frames closed with
    // it already and YAWT_q_con_close is a no-op once _is_closing(con).
    // An ack-eliciting packet is recorded below. The ACK frame is built when
    // the datagram is flushed (or later, on the held path).
    int ack_eliciting = 0;
    if (_handle_frames(con, &pkt, now, &ack_eliciting) != YAWT_Q_OK) {
      YAWT_q_con_close(con, YAWT_Q_ERR_PROTOCOL_VIOLATION);
      continue;
    }
    if (ack_eliciting)
      _ackbuf_push(con, (uint8_t)level, full_pn);
    // Held path passes NULL and leaves the record in con->ackbuf[level].
    // Closing-state and Retry already drained above; they do not come through here.
    _note_flush(flush_out, con, now);
  }
  if (rc.err != YAWT_Q_OK) {
    YAWT_LOG(YAWT_LOG_ERROR, "Packet parse error: %s (%d) at cursor %zu",
             YAWT_err_str(rc.err), rc.err, rc.cursor);
  }
  return rc.err;
}

YAWT_Err_t YAWT_q_con_rx(const YAWT_Q_Endpoint_t *ep, uint8_t *data, size_t len,
                         const YAWT_Q_PeerAddr_t *peer_addr, double now) {
  YAWT_Q_Context_t *flush = NULL;
  YAWT_Err_t err = _con_rx(ep, data, len, peer_addr, now, &flush);
  // One datagram is usually one recorded PN. flush builds that ACK the same
  // way it builds a longer run, then sends.
  if (flush)
    YAWT_q_con_flush_tx(flush, now);
  return err;
}

YAWT_Err_t YAWT_q_con_rx_held(const YAWT_Q_Endpoint_t *ep, uint8_t *data, size_t len,
                              const YAWT_Q_PeerAddr_t *peer_addr, double now) {
  return _con_rx(ep, data, len, peer_addr, now, NULL);
}

// --- Packet packer ---

// Map encryption level to packet type
static YAWT_Q_Packet_Type_t _level_to_pkt_type(uint8_t level) {
  switch (level) {
    case YAWT_Q_LEVEL_INITIAL:     return YAWT_Q_PKT_TYPE_INITIAL;
    case YAWT_Q_LEVEL_EARLY:       return YAWT_Q_PKT_TYPE_0RTT;
    case YAWT_Q_LEVEL_HANDSHAKE:   return YAWT_Q_PKT_TYPE_HANDSHAKE;
    default:                        return YAWT_Q_PKT_TYPE_1RTT;
  }
}


// Get next packet number for a given level
static uint64_t _next_pn(YAWT_Q_Context_t *con, uint8_t level) {
  return con->stats.next_pkt_num_tx[level]++;
}

// RFC 9000 §4.1: admit a queued STREAM frame under the peer's limits.
// A retransmit (stream_end at or below tx_sent_offset) consumes no new credit
// and is always admitted. The sent meters advance when the frame is copied
// into the packet, so later frames in the same packet see the cumulative
// effect.
static int _stream_frame_admit(const YAWT_Q_Context_t *con,
                               const YAWT_Q_WireFrame_t *f,
                               const YAWT_Q_Stream_t *m,
                               int *stream_blocked, int *conn_blocked) {
  *stream_blocked = 0;
  *conn_blocked = 0;

  if (!m) return 1;  // invariant: send_stream creates metadata before enqueue

  // Nothing beyond the sent high-water needs new credit.
  if (f->stream_end <= m->tx_sent_offset) return 1;

  uint64_t new_bytes = f->stream_end - m->tx_sent_offset;
  if (f->stream_end > m->fc.tx_max_data) {
    *stream_blocked = 1;
    return 0;
  }

  uint64_t room = con->peer_fc.max_data > con->stats.fc_tx_bytes
                ? con->peer_fc.max_data - con->stats.fc_tx_bytes
                : 0;
  if (new_bytes > room) {
    *conn_blocked = 1;
    return 0;
  }
  return 1;
}

// Advance the per-stream sent high-water and its connection-level cache.
// Called only after the frame has been copied into the packet. Returns 1 when
// new credit was consumed (a retransmit or overlap returns 0).
static int _stream_commit_sent(YAWT_Q_Context_t *con, const YAWT_Q_WireFrame_t *f,
                               YAWT_Q_Stream_t *m) {
  if (!m || f->stream_end <= m->tx_sent_offset) return 0;

  con->stats.fc_tx_bytes = _saturating_add(con->stats.fc_tx_bytes,
                                           f->stream_end - m->tx_sent_offset);
  m->tx_sent_offset = f->stream_end;
  return 1;
}

static void _drain_tx(YAWT_Q_Context_t *con, double now) {
  if (con->guard_tx_draining) return;
  con->guard_tx_draining = true;

  if (ANB_slab_item_count(con->tx_buffer) == 0) goto out;

  uint32_t stream_in_flight = con->stats.cc.stream_in_flight;

  for (int lvl = 0; lvl < 4; lvl++) {
    // A clear level has no frame with last_sent == 0. In-flight frames do not
    // keep the flag set, so this is not a walk.
    if (!con->tx_level_dirty[lvl]) continue;
    // Send all queued packets for this level
    while (1) {
      // RFC 9000 §8.1 anti-amplification is met structurally: a server
      // connection is created only from a validated Retry token, so it is born
      // with YAWT_Q_STATE_ADDR_VALIDATED set and no flight here is ever sent to
      // an unvalidated peer. The sole pre-validation server output is the
      // stateless Retry datagram, bounded by the single Initial it answers.

      int handshake = lvl <= YAWT_Q_LEVEL_HANDSHAKE;
      size_t pkt_n = _calc_tx_udp_payload_size(con, handshake);
      size_t hdr_overhead = handshake ? (size_t)YAWT_Q_LONG_HDR_OVERHEAD
                                      : (size_t)YAWT_Q_SHORT_HDR_OVERHEAD;
      size_t max_payload = pkt_n > hdr_overhead ? pkt_n - hdr_overhead : 0;
      if (lvl == YAWT_Q_LEVEL_INITIAL && con->retry_token && con->retry_token_len > 0) {
        // Deduct the Retry token and its varint length overhead so frame
        // packing stays within pkt_n (+1 covers the 70-byte worst-case
        // Initial header vs 69-byte YAWT_Q_LONG_HDR_OVERHEAD).
        size_t tok_varint_extra = (con->retry_token_len < 64) ? 0
                                : (con->retry_token_len < 16384) ? 1 : 3;
        size_t tok_extra = con->retry_token_len + tok_varint_extra + 1;
        if (tok_extra >= max_payload) {
          YAWT_LOG(YAWT_LOG_ERROR, "Retry token too large (%zu bytes) for Initial packet",
                   con->retry_token_len);
          break;
        }
        max_payload -= tok_extra;
      }
      size_t buf_n = pkt_n;
      if (buf_n == 0) break;
      uint8_t payload[buf_n];
      uint8_t pkt_out[buf_n];
      size_t payload_len = 0;
      int found = 0;
      int held = 0;
      uint64_t pn = 0;
      int have_pn = 0;

      ANB_SlabIter_t iter = {0};
      size_t item_size;
      uint8_t *item;

      while ((item = ANB_slab_peek_item_iter(con->tx_buffer, &iter, &item_size)) != NULL) {
        YAWT_Q_WireFrame_t *f = NULL;
        uint8_t *frame_bytes = NULL;
        if (!YAWT_q_wire_item(item, item_size, &f, &frame_bytes)) {
          YAWT_LOG(YAWT_LOG_ERROR, "invalid item in tx_buffer: size %zu, aborting", item_size);
          abort();
        }

        //see process_ack - this removes frames from tx_buffer
        if (f->level != lvl || f->last_sent != 0) continue;

        // RFC 9000 §3.3: no STREAM or STREAM_DATA_BLOCKED frame may follow
        // RESET_STREAM. reset_stream() no longer purges the queue, so enforce
        // the invariant here, where frames are actually admitted to a packet.
        // A handler can reset mid-drain, so this check cannot be a one-time
        // sweep at the top of the loop.
        YAWT_Q_StreamUserData_t *sud = NULL;
        YAWT_Q_Stream_t *m = NULL;
        if (f->type == YAWT_Q_FRAME_STREAM ||
            f->type == YAWT_Q_FRAME_STREAM_DATA_BLOCKED) {
          sud = _stream_meta_find(con->streams.userdata, f->stream_id);
          m = sud ? SUD_META(sud) : NULL;
          if (_tx_frame_dead(f, m)) {
            _cc_stream_frame_gone(con, f);
            ANB_slab_pop_item(con->tx_buffer, &iter);
            continue;
          }
        }

        // Our send cap, not the peer's credit. A STREAM frame past it stays
        // queued. continue, not break: ACK and other frames in this packet still go.
        // One slot per STREAM frame. A full chunk already fills one packet.
        if (f->type == YAWT_Q_FRAME_STREAM &&
            stream_in_flight >= con->stats.cc.stream_cwnd) {
          held = 1;
          continue;
        }

        // RFC 9000 §4.1: gate each STREAM frame on its own end offset. A frame
        // that straddles the remaining window waits whole for the next
        // MAX_DATA / MAX_STREAM_DATA; skipped frames from a blocked stream have
        // larger ends, so `continue` naturally stops that stream without
        // stopping other streams.
        if (f->type == YAWT_Q_FRAME_STREAM) {
          int stream_blocked = 0;
          int conn_blocked = 0;
          if (!_stream_frame_admit(con, f, m, &stream_blocked, &conn_blocked)) {
            if (conn_blocked) _conn_fc_block(con);
            if (stream_blocked) _stream_fc_block(con, f->stream_id, m);
            held = 1;
            continue;
          }
        }

        if (payload_len + f->wire_len > max_payload) {
          held = 1;
          break;
        }

        // Allocate the packet number only once a frame is actually going in.
        if (!have_pn) {
          if (!YAWT_q_crypto_key_level_available(con->crypto, lvl)) {
            held = 1;
            break;
          }

          // RFC 9000 §12.3: If sending packet number reaches 2^62-1, sender MUST
          // close without CONNECTION_CLOSE or further packets.
          if (con->stats.next_pkt_num_tx[lvl] >= (1ULL << 62)) {
            YAWT_LOG(YAWT_LOG_ERROR,
                     "packet number overflow: level %d reached 2^62-1, closing connection", lvl);
            _record_close(con, YAWT_Q_ERR_AEAD_LIMIT_REACHED, "packet number space exhausted",
                          sizeof("packet number space exhausted") - 1,
                          YAWT_Q_STATE_SELF_CLOSE_CLOSING);
            goto out;
          }

          pn = _next_pn(con, lvl);
          have_pn = 1;
        }

        memcpy(payload + payload_len, frame_bytes, f->wire_len);
        payload_len += f->wire_len;
        found = 1;

        // ACK frames are one-shot: RFC 9000 §13.2.1 says ACK info is regenerated
        // from current rx state, never retransmitted.
        if (f->type == YAWT_Q_FRAME_ACK) {
          ANB_slab_pop_item(con->tx_buffer, &iter);
          continue;
        }

        f->last_sent = now;
        f->packet_num = pn;
        if (f->type == YAWT_Q_FRAME_STREAM) {
          stream_in_flight++;
          con->stats.cc.stream_in_flight++;
        }
        if (f->type == YAWT_Q_FRAME_STREAM && _stream_commit_sent(con, f, m)) {
          _fc_stream_tx_threshold_check(con, sud);
          _fc_conn_tx_threshold_check(con);
        }
      }

      // The scan reached the end and every unsent frame of this level was
      // taken or dropped. Clear before send: an EVT_TX handler may enqueue
      // and set the flag, and the next pass of this loop will see it. A
      // break above (full packet, no keys, cwnd, flow control) leaves it set.
      if (!held)
        con->tx_level_dirty[lvl] = false;

      if (!found) break;

      YAWT_Q_Packet_Type_t pkt_type = _level_to_pkt_type(lvl);

      YAWT_Q_Packet_t pkt;
      memset(&pkt, 0, sizeof(pkt));
      pkt.type = pkt_type;
      pkt.version = con->version;
      pkt.dest_cid = con->peer_cid;
      pkt.src_cid = con->cid;
      pkt.packet_num = pn;
      pkt.packet_number_length = 4;
      pkt.reserved = 0;
      pkt.payload = payload;
      pkt.payload_len = payload_len;

      if (pkt_type == YAWT_Q_PKT_TYPE_INITIAL) {
        // Echo the Retry token on every Initial after a Retry was accepted
        // (RFC 9000 §8.1.2: "repeated ... in all Initial packets"). NULL for a
        // server and for a client that has not (yet) been Retried.
        if (con->retry_token && con->retry_token_len > 0) {
          pkt.extra.initial.token_len = con->retry_token_len;
          pkt.extra.initial.token = con->retry_token;
        } else {
          pkt.extra.initial.token_len = 0;
          pkt.extra.initial.token = NULL;
        }
      } else if (pkt_type == YAWT_Q_PKT_TYPE_1RTT) {
        /* Stored value, not a fresh draw. memset above cleared it. */
        pkt.extra.one_rtt.spin_bit = con->spin_bit;
      }

      int wire_len = YAWT_q_encode_packet(&pkt, con->crypto, pkt_out, buf_n);
      if (wire_len < 0) {
        // Frames are already marked sent and accounted; there is no clean
        // rollback. Treat an encode failure as fatal for this connection.
        YAWT_LOG(YAWT_LOG_ERROR, "packet encode failed: %d", wire_len);
        _record_close(con, YAWT_Q_ERR_INTERNAL_ERROR, "packet encode failed",
                      sizeof("packet encode failed") - 1,
                      YAWT_Q_STATE_SELF_CLOSE_CLOSING);
        goto out;
      }

      size_t send_size = (size_t)wire_len;
      YAWT_Q_EventParam_t param;
      memset(&param, 0, sizeof(param));
      param.P_EVT_TX.buf = pkt_out;
      param.P_EVT_TX.len = send_size;
      param.P_EVT_TX.peer = &con->peer_addr;
      param.P_EVT_TX.endpoint_user_data = con->endpoint_user_data;
      _event_handler(con, YAWT_Q_EVT_TX, param);
      con->stats.last_tx = now;
    }
  }

out:
  con->guard_tx_draining = false;
}


// STREAM frame overhead: 1 type + 8 stream_id + 8 offset + 8 length = 25 bytes max
#define YAWT_Q_STREAM_FRAME_OVERHEAD 25

// Shared TX-side setup for send_stream and reset_stream: validate the stream's
// direction and the peer's stream limit, allocate metadata for this ID on
// first use, reject closed/TX-terminal streams, and keep next_stream_id ahead
// of a hardcoded local ID.
static YAWT_Err_t _stream_tx_prepare(YAWT_Q_Context_t *con, uint64_t stream_id,
                                     YAWT_Q_StreamUserData_t **out_sud) {
  bool is_bidi = (stream_id & 0x02) == 0;
  bool peer = _stream_peer_opened(con, stream_id);
  // A peer-initiated unidirectional stream is receive-only (RFC 9000 §2.1):
  // there is no send half to write to.
  if (peer && !is_bidi) {
    YAWT_LOG(YAWT_LOG_WARN, "TX: stream %lu is receive-only", stream_id);
    return YAWT_Q_ERR_INVALID_PARAM;
  }
  // RFC 9000 §4.6: our stream N may be used only while N/4 < the peer's MAX_STREAMS.
  if (!peer) {
    uint64_t limit = is_bidi ? con->peer_fc.max_streams_bidi : con->peer_fc.max_streams_uni;
    if ((stream_id >> 2) >= limit) {
      YAWT_LOG(YAWT_LOG_WARN, "max_streams exceeded: stream=%lu, limit=%lu", stream_id, limit);
      return YAWT_Q_ERR_INVALID_PARAM;
    }
  }

  YAWT_Q_StreamUserData_t *sud = _stream_meta_find(con->streams.userdata, stream_id);
  if (sud) {
    YAWT_Q_Stream_t *m = SUD_META(sud);
    if (!m || m->close_time >= 0.0) {
      YAWT_LOG(YAWT_LOG_WARN, "TX: Stream %lu is closed", stream_id);
      return YAWT_Q_ERR_INVALID_PARAM;
    }
  } else {
    // Allocate metadata for this ID on first use. No lower IDs are created:
    // the local watermark is ours, not the peer's. A peer-initiated bidi ID
    // can reach here before the peer opens it (a §3.1 state violation we do
    // not police yet); the RX path advances peer_opened_* when the peer
    // actually opens the range.
    sud = _stream_alloc(con, stream_id);
    if (!sud) {
      YAWT_LOG(YAWT_LOG_ERROR, "TX: Failed to allocate stream metadata for stream %lu", stream_id);
      return YAWT_Q_ERR_ALLOC;
    }
    YAWT_LOG(YAWT_LOG_INFO, "TX: Stream %lu: new stream metadata allocated", stream_id);
  }
  if (!_stream_state_allows_tx(SUD_META(sud))) {
    // Normal for STOP_SENDING after FIN (RFC 9000 §3.5: do not reset then).
    YAWT_LOG(YAWT_LOG_INFO, "TX: stream %lu is already finished sending", stream_id);
    return YAWT_Q_ERR_INVALID_PARAM;
  }
  // Keep next_stream_id ahead of a hardcoded local send.
  if (!peer) {
    uint64_t *nextp = is_bidi ? &con->streams.next_local_stream_id_bidi
                              : &con->streams.next_local_stream_id_uni;
    if (stream_id >= *nextp) *nextp = stream_id + 4;
  }

  *out_sud = sud;
  return YAWT_Q_OK;
}

YAWT_Err_t YAWT_q_con_send_stream(YAWT_Q_Context_t *con, uint64_t stream_id,
                                       const YAWT_Q_IoVec_t *iov, int iov_count, int fin) {
  if (!con) return YAWT_Q_ERR_INVALID_PARAM;
  if (iov_count < 0) return YAWT_Q_ERR_INVALID_PARAM;
  if (iov_count > 0 && !iov) return YAWT_Q_ERR_INVALID_PARAM;

  YAWT_Q_StreamUserData_t *sud = NULL;
  YAWT_Err_t prep = _stream_tx_prepare(con, stream_id, &sud);
  if (prep != YAWT_Q_OK) return prep;

  size_t total_len = 0;
  for (int i = 0; i < iov_count; i++) {
    if (iov[i].len > 0 && !iov[i].buf) return YAWT_Q_ERR_INVALID_PARAM;
    total_len += iov[i].len;
  }

  /* The offset of iov[0] byte 0, i.e. the base of this whole write. The encoder
   * adds iov_offset to it, so it must NOT be the advancing tx_next_offset:
   * that already contains the chunks queued so far, which put chunk k on the
   * wire at 2*k*CHUNK and left gaps no retransmission fills.
   * C_BUGS_ADDRESSED.md #38; tests/test_fc_limits.c holds it. */
  uint64_t stream_base = SUD_META(sud)->tx_next_offset;
  size_t iov_pos = 0;
  while (iov_pos < total_len || (total_len == 0 && fin)) {
    size_t pkt = _calc_tx_udp_payload_size(con, 0);
    if (pkt <= YAWT_Q_SHORT_HDR_OVERHEAD + YAWT_Q_STREAM_FRAME_OVERHEAD)
      return YAWT_Q_ERR_INVALID_PARAM;
    size_t chunk_max = pkt - YAWT_Q_SHORT_HDR_OVERHEAD - YAWT_Q_STREAM_FRAME_OVERHEAD;
    uint8_t chunk_buf[chunk_max];
    YAWT_Q_Frame_Stream_t sf;
    size_t new_iov_pos = 0;
    YAWT_Err_t err = YAWT_q_encode_frame_stream(iov, iov_count, iov_pos,
                                                       chunk_max,
                                                       stream_id, stream_base,
                                                       fin, &sf, chunk_buf, sizeof(chunk_buf),
                                                       &new_iov_pos);
    if (err != YAWT_Q_OK) return err;

    err = YAWT_q_enqueue_frame_stream(con, &sf);
    if (err != YAWT_Q_OK) return err;

    size_t chunk = new_iov_pos - iov_pos;
    SUD_META(sud)->tx_next_offset += chunk;
    iov_pos = new_iov_pos;

    if (total_len == 0 && fin) break;
  }

  if (fin) SUD_META(sud)->state |= YAWT_Q_STREAM_FIN_SENT;
  return YAWT_Q_OK;
}

uint32_t YAWT_q_con_stream_frames_in_flight(YAWT_Q_Context_t *con) {
  return con ? con->stats.cc.stream_in_flight : 0;
}

size_t YAWT_q_con_tx_frames_in_queue(YAWT_Q_Context_t *con) {
  ANB_Slab_t *slab = con ? con->tx_buffer : NULL;
  return slab ? ANB_slab_item_count(slab) : 0;
}

const YAWT_Q_ConnectionStats_t *YAWT_q_con_get_stats(const YAWT_Q_Context_t *con) {
  return con ? &con->stats : NULL;
}

YAWT_Err_t YAWT_q_con_reset_stream(YAWT_Q_Context_t *con, uint64_t stream_id,
                                         uint64_t app_error_code) {
  if (!con) return YAWT_Q_ERR_INVALID_PARAM;

  // RFC 9000 §3.1: RESET_STREAM may be the first frame that mentions a
  // stream, so allocate metadata for this ID on first use just like
  // send_stream does.
  YAWT_Q_StreamUserData_t *sud = NULL;
  YAWT_Err_t prep = _stream_tx_prepare(con, stream_id, &sud);
  if (prep != YAWT_Q_OK) return prep;

  // RFC 9000 §4.5: final size is one higher than the largest offset actually
  // sent, not the offset of queued-but-unsent data. A stream created here has
  // sent nothing, so its final size is 0.
  YAWT_Err_t err = YAWT_q_enqueue_frame_reset_stream(con, stream_id, app_error_code,
                                                      SUD_META(sud)->tx_sent_offset);
  if (err != YAWT_Q_OK) {
    YAWT_LOG(YAWT_LOG_ERROR, "reset_stream: failed to enqueue RESET_STREAM for stream %lu: %s",
             stream_id, YAWT_err_str(err));
    return err;
  }

  SUD_META(sud)->state |= YAWT_Q_STREAM_RESET_SENT;
  return YAWT_Q_OK;
}

YAWT_Err_t YAWT_q_con_stop_sending(YAWT_Q_Context_t *con, uint64_t stream_id,
                                          uint64_t app_error_code) {
  if (!con) return YAWT_Q_ERR_INVALID_PARAM;

  YAWT_Q_StreamUserData_t *sud = _stream_meta_find(con->streams.userdata, stream_id);
  if (!sud) return YAWT_Q_ERR_INVALID_PARAM;
  YAWT_Q_Stream_t *m = SUD_META(sud);
  if (!m || m->close_time >= 0.0) return YAWT_Q_ERR_INVALID_PARAM;
  // STOP_SENDING asks the peer to stop its send half. A locally initiated uni
  // stream is send-only, so there is nothing to stop (RFC 9000 §19.5).
  if ((stream_id & 0x02) != 0 && !_stream_peer_opened(con, stream_id))
    return YAWT_Q_ERR_INVALID_PARAM;
  if (!_stream_should_rx(m)) return YAWT_Q_ERR_INVALID_PARAM;

  YAWT_Err_t err = YAWT_q_enqueue_frame_stop_sending(con, stream_id, app_error_code);
  if (err != YAWT_Q_OK) return err;
  // Later data is ignored; the maintain sweep reclaims what is buffered.
  // Do not drop it here: this can run from inside an EVT_STREAM handler, and
  // popping the slab item being delivered would invalidate the app's frame.
  m->state |= YAWT_Q_STREAM_STOPPED_SENT;
  return YAWT_Q_OK;
}

void YAWT_q_con_set_stream_rx_limit(YAWT_Q_Context_t *con, uint64_t stream_id, uint64_t new_limit) {
  if (!con) return;
  YAWT_Q_StreamUserData_t *sud = _stream_meta_find(con->streams.userdata, stream_id);
  if (!sud) return;
  YAWT_Q_Stream_t *m = SUD_META(sud);
  if (!m || m->close_time >= 0.0) return;
  // A locally initiated uni stream is send-only: it has no RX half to grow.
  // _stream_should_rx cannot catch it (no RX state bit is ever set), and
  // MAX_STREAM_DATA on a send-only stream is a §19.10 violation.
  if ((stream_id & 0x02) != 0 && !_stream_peer_opened(con, stream_id)) return;
  if (!_stream_should_rx(m)) return;
  // Never advertise more than delivered + the stream cap, and never lower.
  uint64_t ceiling = _saturating_add(m->rx_next_offset, _stream_fc_rx_cap());
  if (new_limit > ceiling) new_limit = ceiling;
  if (new_limit > m->fc.rx_max_data) {
    m->fc.rx_max_data = new_limit;
    if (YAWT_q_enqueue_frame_max_stream_data(con, stream_id, new_limit) == YAWT_Q_OK)
      con->stats.max_stream_data_tx++;
  }
}

void YAWT_q_con_set_conn_rx_limit(YAWT_Q_Context_t *con, uint64_t new_limit) {
  if (!con) return;
  uint64_t ceiling = _saturating_add(_conn_fc_rx_delivered(con), _conn_fc_rx_cap());
  if (new_limit > ceiling) new_limit = ceiling;
  if (new_limit > con->local_fc.max_data) {
    con->local_fc.max_data = new_limit;
    if (YAWT_q_enqueue_frame_max_data(con, new_limit) == YAWT_Q_OK)
      con->stats.max_data_tx++;
  }
}

// Effective idle timeout for a connection (seconds). Returns 0 if no limit.
// Clamped to security policy min_idle_timeout_ms floor.
static double _effective_idle_timeout(YAWT_Q_Context_t *con) {
  uint64_t local = con->local_fc.max_idle_timeout;
  uint64_t peer = con->peer_fc.max_idle_timeout;
  uint64_t ms = 0;
  if (local > 0 && peer > 0) ms = (local < peer) ? local : peer;
  else if (local > 0) ms = local;
  else ms = peer;

  uint64_t floor = YAWT_q_security_get()->min_idle_timeout_ms;
  if (ms > 0 && floor > 0 && ms < floor) ms = floor;

  return (double)ms / 1000.0;
}

const YAWT_Q_MaintenanceConfig_t *YAWT_q_con_get_maint_config(void) {
  return &_maint_cfg;
}

// Check if connection should be torn down. Returns 1 if the caller must stop
// processing this connection: either it was freed, or con_free attempted
// teardown and left it registered for a downstream cleanup retry.
// Handles: closing state (stamp -> free after 3x PTO) and idle timeout.
static int _maint_kill(YAWT_Q_Context_t **con, double idle_sec, double now) {
  double closing = (*con)->stats.closing_at;

  // Close initiated but timestamp not yet stamped — stamp it now
  if (_is_closing(*con) && closing == 0) {
    (*con)->stats.closing_at = now;
    return 0;
  }

  // Closing state: real timestamp — free after 3x PTO
  if (closing > 0) {
    double pto = _maint_cfg.retransmit_initial * 3.0;
    if (now - closing > pto) {
      YAWT_LOG(YAWT_LOG_INFO, "Closing period expired: CID=%s",
                YAWT_q_cid_to_hex(&(*con)->cid));
      // close_code/reason already recorded by whoever initiated the close
      // (con_close or peer CONNECTION_CLOSE); con_free emits EVT_CLOSE.
      YAWT_q_con_free(con);
      return 1;
    }
    return 0;
  }

  // Idle timeout
  if (idle_sec <= 0 || (*con)->stats.last_rx == 0) return 0;
  if (now - (*con)->stats.last_rx > idle_sec) {
    YAWT_LOG(YAWT_LOG_INFO, "Idle timeout: CID=%s, %.1fs since last rx",
              YAWT_q_cid_to_hex(&(*con)->cid), now - (*con)->stats.last_rx);
    _record_close(*con, YAWT_Q_OK, "idle timeout", sizeof("idle timeout") - 1, YAWT_Q_STATE_SELF_CLOSE_CLOSING);
    YAWT_q_con_free(con);
    return 1;
  }
  return 0;
}

// Send keepalive PING if approaching idle timeout.
static void _maint_ping(YAWT_Q_Context_t *con, double idle_sec, double now) {
  if (idle_sec <= 0 || con->stats.last_rx == 0 || con->stats.last_tx == 0) return;
  if (!YAWT_q_crypto_is_handshake_complete(con->crypto)) return;
  if (ANB_slab_item_count(con->tx_buffer) > 0) return;
  double keepalive_threshold = idle_sec / 3.0;
  if (now - con->stats.last_tx > keepalive_threshold) {
    YAWT_LOG(YAWT_LOG_INFO, "Keepalive PING: CID=%s", YAWT_q_cid_to_hex(&con->cid));
    YAWT_q_enqueue_frame_ping(con);
  }
}

// Mark timed-out sent frames for retransmit on a single connection.
// Wait is 4 * SRTT * attempts, floored at retransmit_min and capped at 60s.
// A STREAM timeout is a 0.0 window sample; other types do not move it.
// Timed-out DATAGRAM frames are unreliable (RFC 9221 §5.2): drop, no resend.
// retransmit_initial stands in when smoothed_rtt is 0. Retransmits do not
// stop: a late ACK can still retire the frame. A peer that has gone silent
// is reaped by the idle timeout, not by a retry count.
static void _maint_retransmit(YAWT_Q_Context_t *con, double now) {
  ANB_SlabIter_t iter = {0};
  size_t item_size;
  uint8_t *item;

  while ((item = ANB_slab_peek_item_iter(con->tx_buffer, &iter, &item_size)) != NULL) {
    YAWT_Q_WireFrame_t *f = NULL;
    if (!YAWT_q_wire_item(item, item_size, &f, NULL)) continue;
    if (f->last_sent == 0) continue; //only consider frames currently in flight

    // RFC 9001 §4.9.2: After handshake completion, endpoints discard Handshake keys.
    // Any unacknowledged Handshake-level frames can never be ACKed, so purge them
    // to prevent infinite retransmit loops. Not address validation — that flag is
    // set at Retry accept, while these keys are still in use.
    if (f->level == YAWT_Q_LEVEL_HANDSHAKE &&
        YAWT_q_crypto_is_handshake_complete(con->crypto))
    {
      ANB_slab_pop_item(con->tx_buffer, &iter);
      YAWT_LOG(YAWT_LOG_INFO, "Dropping handshake frame after handshake completion: level=%d, type=0x%02x",
                f->level, f->type);
      continue;
    }

    double base = con->stats.smoothed_rtt;
    if (base == 0.0) base = _maint_cfg.retransmit_initial;
    double timeout = 4.0 * base * (double)(f->retransmit_count + 1);
    if (_maint_cfg.retransmit_min > 0.0 && timeout < _maint_cfg.retransmit_min)
      timeout = _maint_cfg.retransmit_min;
    if (timeout > 60.0) timeout = 60.0;

    if (now - f->last_sent > timeout) {
      if (f->type == YAWT_Q_FRAME_DATAGRAM) {
        YAWT_LOG(YAWT_LOG_INFO, "Dropping timed-out DATAGRAM frame: level=%d, attempt=%u, timeout=%.3fs",
                 f->level, f->retransmit_count + 1, timeout);
        ANB_slab_pop_item(con->tx_buffer, &iter);
        continue;
      }
      YAWT_LOG(YAWT_LOG_INFO, "Retransmit: level=%d, type=0x%02x, attempt=%u, timeout=%.3fs",
                f->level, f->type, f->retransmit_count + 1, timeout);
      /* 0.0 for this send. The window halves once per round trip, not per frame. */
      if (f->type == YAWT_Q_FRAME_STREAM) _cc_note(con, 0.0, now);
      _cc_stream_frame_unsent(con, f);
      con->stats.tx_retransmit_frames++;
      f->last_sent = 0;
      f->retransmit_count++;
      if (f->level < 4) con->tx_level_dirty[f->level] = true;
    }
  }
}


// True while tx_buffer still holds a STREAM or RESET_STREAM frame for this
// stream: unsent, or sent and still waiting for its ACK.
static bool _stream_tx_pending(YAWT_Q_Context_t *con, uint64_t stream_id) {
  ANB_SlabIter_t iter = {0};
  size_t item_size;
  uint8_t *item;
  while ((item = ANB_slab_peek_item_iter(con->tx_buffer, &iter, &item_size)) != NULL) {
    YAWT_Q_WireFrame_t *f = NULL;
    if (!YAWT_q_wire_item(item, item_size, &f, NULL)) continue;
    if (f->stream_id != stream_id) continue;
    if (f->type == YAWT_Q_FRAME_STREAM || f->type == YAWT_Q_FRAME_RESET_STREAM) return true;
  }
  return false;
}

// Drop reorder-buffer items that can never be delivered again. RX is terminal
// once the stream is stopped, reset, finished, closed, or reaped, so the frames
// only occupy the reorder cap. Runs only from maintain, outside any RX
// dispatch: an item being handed to an EVT_STREAM handler must not be popped.
static void _maint_drop_dead_rx(YAWT_Q_Context_t *con) {
  ANB_SlabIter_t iter = {0};
  size_t item_size;
  uint8_t *item;
  while ((item = ANB_slab_peek_item_iter(con->stream_rx, &iter, &item_size)) != NULL) {
    YAWT_Q_Frame_Stream_t hdr;
    if (!_rx_reorder_view(item, item_size, &hdr)) {
      ANB_slab_pop_item(con->stream_rx, &iter);
      continue;
    }
    YAWT_Q_StreamUserData_t *sud =
        _stream_meta_find(con->streams.userdata, hdr.stream_id);
    YAWT_Q_Stream_t *m = sud ? SUD_META(sud) : NULL;
    if (!m || m->close_time >= 0.0 || !_stream_should_rx(m)) {
      ANB_slab_pop_item(con->stream_rx, &iter);
    }
  }
}

// Drop queued TX frames that can never be sent again. Complements the pack-time
// gate in _drain_tx: that gate covers frames the drain reaches, this covers
// frames already sent (waiting for a retransmit timeout) or sitting at a level
// the drain did not visit. Runs before the _stream_tx_pending() close check so
// stale STREAM frames do not delay EVT_STREAM_CLOSE.
static void _maint_drop_dead_tx(YAWT_Q_Context_t *con) {
  ANB_SlabIter_t iter = {0};
  size_t item_size;
  uint8_t *item;
  while ((item = ANB_slab_peek_item_iter(con->tx_buffer, &iter, &item_size)) != NULL) {
    YAWT_Q_WireFrame_t *f = NULL;
    if (!YAWT_q_wire_item(item, item_size, &f, NULL)) continue;
    if (f->type != YAWT_Q_FRAME_STREAM &&
        f->type != YAWT_Q_FRAME_STREAM_DATA_BLOCKED) continue;
    YAWT_Q_StreamUserData_t *sud =
        _stream_meta_find(con->streams.userdata, f->stream_id);
    YAWT_Q_Stream_t *m = sud ? SUD_META(sud) : NULL;
    if (_tx_frame_dead(f, m)) {
      _cc_stream_frame_gone(con, f);
      ANB_slab_pop_item(con->tx_buffer, &iter);
    }
  }
}

// RFC 9000 §3: a stream is closed once every direction it has is finished.
// RX is done on FIN or RESET_STREAM received. TX is done on FIN or RESET_STREAM
// sent, once nothing for the stream is left in tx_buffer (all acked).
//
// Closing and reaping are separate:
//   - At close_time: grant the peer one more stream of that type (MAX_STREAMS),
//     move the stream's final-size credit into the connection meter, and fire
//     EVT_STREAM_CLOSE so H3/WT/APP free their slots.
//   - After the grace period: free the QUIC-only tombstone. Memory only; no
//     protocol state changes, so a late/reordered frame can still be ignored
//     without disturbing flow control.
// Runs only from maintain, never inside an event handler that may hold a sud.
static void _maint_retire_streams(YAWT_Q_Context_t *con, double now) {
  if (_is_closing(con)) return;  // con_free will free everything

  // Reclaim reorder-buffer slots for streams whose RX half is terminal.
  _maint_drop_dead_rx(con);
  // Reclaim queued TX frames that can never be sent (reset, stopped, closed).
  _maint_drop_dead_tx(con);

  // Tombstone lifetime: the policy grace (default 10s) is a floor. Keep it
  // for at least two RTTs as well, so a duplicate or retransmit from a slow
  // peer hits the ignore path instead of resurrecting the stream and
  // double-counting connection flow control.
  double grace = (double)YAWT_q_security_get()->stream_close_grace_ms / 1000.0;
  if (grace <= 0.0) grace = 10.0;
  double rtt_floor = 2.0 * con->stats.smoothed_rtt;
  if (rtt_floor > grace) grace = rtt_floor;

  uint64_t granted_bidi = 0;
  uint64_t granted_uni = 0;
  bool credit_moved = false;
  YAWT_Q_StreamUserData_t *sud, *tmp;
  HASH_ITER(hh, con->streams.userdata, sud, tmp) {
    YAWT_Q_Stream_t *m = SUD_META(sud);
    if (!m) continue;

    if (m->close_time >= 0.0) {
      if (now - m->close_time < grace) continue;
      YAWT_LOG(YAWT_LOG_INFO, "Stream %lu: grace expired, reaping metadata", sud->stream_id);
      if (sud->user_data[YAWT_UD_H3] || sud->user_data[YAWT_UD_WT]) {
        YAWT_LOG(YAWT_LOG_ERROR, "Stream %lu: H3/WT slot not cleared on EVT_STREAM_CLOSE, leaking it",
                 sud->stream_id);
      }
      _stream_free(con, sud);
      continue;
    }

    const uint64_t stream_id = sud->stream_id;
    bool bidi = (stream_id & 0x02) == 0;
    bool peer_initiated = _stream_peer_opened(con, stream_id);
    // A uni stream only has the direction of the endpoint that opened it.
    bool has_rx = bidi || peer_initiated;
    bool has_tx = bidi || !peer_initiated;

    // A half is done only when it reached a final size, not merely when it was
    // stopped. STOPPED_* leave the final size unknown, and a FIN still behind a
    // gap has bytes to deliver; closing either would strand credit.
    bool rx_done = !has_rx ||
                   (m->state & (YAWT_Q_STREAM_FIN_RECEIVED | YAWT_Q_STREAM_RESET_RECEIVED)) != 0;
    bool tx_done = !has_tx ||
                   ((m->state & (YAWT_Q_STREAM_FIN_SENT | YAWT_Q_STREAM_RESET_SENT)) != 0 &&
                    !_stream_tx_pending(con, stream_id));
    if (!rx_done || !tx_done) continue;

    YAWT_LOG(YAWT_LOG_INFO, "Stream %lu: both directions done, closing", stream_id);
    m->close_time = now;
    con->streams.rx_closed_final_size_sum = _saturating_add(con->streams.rx_closed_final_size_sum, _stream_rx_credit(m));
    credit_moved = true;

    // Only peer-initiated streams consume the limit we advertised.
    if (peer_initiated) {
      if (bidi) {
        con->local_fc.max_streams_bidi++;
        granted_bidi++;
      } else {
        con->local_fc.max_streams_uni++;
        granted_uni++;
      }
    }
    _stream_close_event(con, sud);
  }

  // Advertise the new limits once per type, after every close in this pass.
  if (granted_bidi) {
    if (YAWT_q_enqueue_frame_max_streams(con, 1, con->local_fc.max_streams_bidi) != YAWT_Q_OK) {
      YAWT_LOG(YAWT_LOG_WARN, "failed to enqueue MAX_STREAMS(bidi)");
    }
  }
  if (granted_uni) {
    if (YAWT_q_enqueue_frame_max_streams(con, 0, con->local_fc.max_streams_uni) != YAWT_Q_OK) {
      YAWT_LOG(YAWT_LOG_WARN, "failed to enqueue MAX_STREAMS(uni)");
    }
  }
  // Moving final-size credit into the closed meter can cross the connection
  // RX threshold (especially after a reset discarded bytes). Grow now rather
  // than waiting for the peer's DATA_BLOCKED.
  if (credit_moved) _preemptive_fc_conn_rx_limit_check(con);
}

void YAWT_q_con_flush_tx(YAWT_Q_Context_t *con, double now) {
  if (!con) return;
  // RFC 9000 §10.2.2: a draining connection sends nothing. Self-close still
  // flushes, so CONNECTION_CLOSE does not wait for maintain. A drain already
  // in progress (an EVT_TX handler) must not build ACKs the outer drain has
  // already walked past; the outer flush sends them.
  if (con->state & YAWT_Q_STATE_PEER_CLOSE_DRAINING) return;
  if (con->guard_tx_draining) return;
  YAWT_q_enqueue_frame_ack(con);
  _drain_tx(con, now);
}

// Reentrancy guard: handlers invoked from maintain can call back into the
// public API. A nested maintain would walk _hash_cid while the outer walk is
// live, and _maint_kill can free the connection the outer loop holds as
// `tmp`. Ignore nested calls; the outer pass completes the work. File scope,
// not per-connection: the walk itself is global.
static bool _guard_maintain = false;

void YAWT_q_con_maintain(double now) {
  if (_guard_maintain) {
    YAWT_LOG(YAWT_LOG_DEBUG, "con_maintain: reentrant call ignored");
    return;
  }
  _guard_maintain = true;

  YAWT_Q_Context_t *con, *tmp;
  HASH_ITER(hh_cid, _hash_cid, con, tmp) {
    double idle_sec = _effective_idle_timeout(con);
    if (_maint_kill(&con, idle_sec, now)) continue;
    if (con->state & YAWT_Q_STATE_PEER_CLOSE_DRAINING) continue;
    _maint_ping(con, idle_sec, now);
    _maint_retransmit(con, now);
    _maint_retire_streams(con, now);

    _drain_tx(con, now);
  }

  _guard_maintain = false;
}

const YAWT_Q_Cid_t *YAWT_q_con_get_cid(const YAWT_Q_Context_t *con) {
  return &con->cid;
}


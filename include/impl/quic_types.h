/**
 * @file impl/quic_types.h
 * @brief QUIC connection and stream internal struct definitions.
 * @note Include this header only if you need direct access to connection internals.
 *       Most users should use the public API in quic_connection.h.
 */

// NOTE: The IMPL headers are to discourage direct access to certain structures that should be opaque to the app layer,
// not for separating internal vs public API
// the library does not really have "private" API, as you can also use it to implement QUIC at a lower level than the connection API
#pragma once

#include "../quic_types.h"

#include <allocnbuffer/slab.h>
#include "../quic_connection.h"
#include <uthash/uthash.h>
#include <uthash/utlist.h>
#include "../crypt.h"

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Per-connection stream table state.
 * @note Embedded by value in YAWT_Q_Context_t so the connection struct carries
 *       one member for stream bookkeeping instead of scattering it.
 *       `userdata` is the uthash head. `next_local_stream_id_*` is the next
 *       unused locally-initiated ID per direction (our watermark).
 *       `peer_opened_*` counts peer-initiated streams ever opened per type (the
 *       peer's watermark + 1); `local_fc.max_streams_*` is the advertised
 *       cumulative limit. A compliant peer keeps
 *       `peer_opened_* <= local_fc.max_streams_*`.
 *       `rx_closed_final_size_sum` is the connection-level
 *       credit moved from streams at close (RFC 9000 §4.5).
 */
typedef struct {
  YAWT_Q_StreamUserData_t *userdata;   // uthash head, keyed on stream_id
  uint64_t next_local_stream_id_bidi;
  uint64_t next_local_stream_id_uni;
  uint64_t peer_opened_bidi;
  uint64_t peer_opened_uni;
  uint64_t rx_closed_final_size_sum;
} YAWT_Q_StreamRegistry_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief A QUIC connection.
 * @note Owned by the QUIC layer (created in con_create, destroyed in con_free).
 *       Indexed in global CID hash table; found via con_find_by_cid.
 *       Threading: NOT thread-safe — one libev loop drives all connections. All
 *       fields are mutated only on that thread, synchronously with con_rx / con_maintain.
 *       Most fields are QUIC-internal; `user_data[]` is the app's per-slot array.
 */
struct YAWT_Q_Context_t {
  YAWT_Q_Cid_t cid;
  YAWT_Q_Cid_t peer_cid;
  YAWT_Q_Cid_t original_dcid;     // client's random DCID from first Initial (Retry tag / TP validation; cleared once handshake completes)
  uint32_t version;
  ANB_Slab_t *recv_buffer;
  ANB_Slab_t *tx_buffer;            // queued frames: YAWT_Q_WireFrame_t header, then wire_len bytes
  UT_hash_handle hh_cid;
  YAWT_Q_PeerAddr_t peer_addr;
  void *endpoint_user_data;         // opaque app pointer copied from YAWT_Q_Endpoint_t.user_data
  YAWT_Q_Crypto_t *crypto;
  ANB_Slab_t *stream_rx;            // out-of-order RX: YAWT_Q_Frame_Stream_t header, then payload bytes
  YAWT_Q_StreamRegistry_t streams;  // stream table: hash head, ID watermarks, closed credit
  YAWT_Q_FlowControl_t local_fc;    // our limits (what we advertise to peer)
  YAWT_Q_FlowControl_t peer_fc;     // peer's limits (what we respect when sending)
  bool data_blocked;              /* edge-trigger: connection-level DATA_BLOCKED sent */
  bool tx_threshold_sent;         /* edge-trigger: connection-level TX threshold alert sent */
  bool guard_tx_draining;         /* reentrancy guard: _drain_tx is active */
  YAWT_Q_Con_Role_t role;         /* client or server */
  /* RFC 9000 §17.4. Value written on every 1-RTT send. Starts at 0.
   * A 1-RTT packet that raises the high-water PN updates it: the server
   * copies the received bit, the client stores the inverse. Not a sample,
   * and not read by the retransmit timer. */
  uint8_t spin_bit;
  /* Largest PN acknowledged in each space. Starts at 0, so the first
   * packet (PN 0) is not a sample; a later higher PN is. A reorder does
   * not move it. */
  uint64_t largest_acked[4];
  /* Packet numbers accepted but not yet ACKed, one slot per encryption level.
   * Indexed like largest_acked. con_rx flushes these before it returns;
   * con_rx_held leaves them until YAWT_q_con_flush_tx(). calloc'd empty. */
  YAWT_Q_ACKBuf_t ackbuf[4];
  /* True when this level may have a frame with last_sent == 0. Set on
   * enqueue and when a sent frame is re-armed. _drain_tx skips a clear
   * level and clears the flag only after a scan that leaves no unsent
   * frame behind. calloc'd false. */
  bool tx_level_dirty[4];
  YAWT_Q_ConnectionStats_t stats;   // counters, timers, RTT, and congestion state
  void *user_data[YAWT_UD_COUNT];   // opaque per-slot state; QUIC never dereferences
  uint64_t close_code;              // recorded by close triggers, emitted once by con_free
  char close_reason[256];           // bounded, null-terminated; "" if none
  bool close_events_sent;           // EVT_STREAM_CLOSE/EVT_CLOSE already dispatched
  YAWT_Q_ConnState_t state;         // RFC 9000 §10.2: OPEN, SELF_CLOSE_CLOSING, or PEER_CLOSE_DRAINING
  uint32_t closing_rx_count;        // RFC 9000 §10.2.1: packet counter for closing-state rate limiting

  /* Client Retry echo (RFC 9000 §8.1.2): the token from an accepted Retry packet,
   * copied out of the transient datagram buffer so every subsequent Initial can
   * carry it. NULL until a Retry is accepted; freed in con_free. Server
   * connections never use these fields. */
  uint8_t *retry_token;
  size_t   retry_token_len;

  /* UDP payload we send in a short-header application packet. Initial,
   * 0-RTT, and Handshake stay at YAWT_Q_DEFAULT_PKT_SIZE. Set to that constant
   * at create. A later path-MTU step may raise this, not past
   * YAWT_Q_MAX_RX_PKT_SIZE. Not the advertised max_udp_payload_size; the
   * send path also mins with the peer's limit. */
  size_t tx_pkt_size;
};

/* UDP payload this connection may send. handshake is Initial, 0-RTT, and
 * Handshake: their ceiling is YAWT_Q_DEFAULT_PKT_SIZE. Otherwise the ceiling is
 * tx_pkt_size. Both are capped by the receive define and by the peer's
 * max_udp_payload_size (0 means the RFC default). */
static inline size_t _calc_tx_udp_payload_size(const YAWT_Q_Context_t *con, int handshake) {
  size_t ours = handshake ? (size_t)YAWT_Q_DEFAULT_PKT_SIZE : con->tx_pkt_size;
  if (ours > (size_t)YAWT_Q_MAX_RX_PKT_SIZE) ours = (size_t)YAWT_Q_MAX_RX_PKT_SIZE;
  uint64_t peer = con->peer_fc.max_udp_payload_size;
  if (peer == 0 || peer > YAWT_Q_MAX_UDP_PAYLOAD) peer = YAWT_Q_MAX_UDP_PAYLOAD;
  return ours < peer ? ours : (size_t)peer;
}

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Stream metadata — one per live stream (open or recently closed tombstone), hung off its con->streams.userdata entry.
 * @note Tracks reassembly + flow-control position so EVT_STREAM can be delivered gap-free.
 *       RFC 9000 §3.1/3.2: TX and RX are independent state machines.
 *       The state field tracks termination reasons (FIN, RESET, STOP_SENDING).
 */
typedef struct {
  uint64_t stream_id;
  uint64_t rx_next_offset;
  uint64_t rx_highest_offset;  // RFC 9000 §4.5: RX flow-control meter — highest offset received, raised to the final size when FIN/RESET_STREAM fixes it (counts each offset once; retransmits/overlaps consume no new credit)
  uint64_t tx_next_offset;     // next stream offset to append to the TX queue; may run ahead of what is sent (not the flow-control meter)
  uint64_t tx_sent_offset;     // RFC 9000 §4.5: highest offset + length placed in a packet — the TX flow-control meter
  uint64_t rx_final_size;  // RFC 9000 §4.5: valid when state has RX_SIZE_KNOWN
  YAWT_Q_StreamFC_t fc;
  uint16_t state;  // bitwise OR of YAWT_Q_StreamState_t flags
  /* Reaping mark. close_time is set once both directions are terminal and all
   * TX is ACKed. The entry then stays as a small tombstone for a grace period
   * to absorb late/reordered frames, and is reaped afterwards (memory only). */
  double close_time;
} YAWT_Q_Stream_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Per-stream user data container — one per created stream, in the con->streams.userdata hash.
 * @note Each protocol layer (QUIC, H3, WT, APP) mallocs its per-stream metadata and stores it in user_data[slot].
 *       The QUIC layer mallocs YAWT_Q_Stream_t and stores it in user_data[YAWT_UD_QUIC].
 *       Upper layers malloc their own structs and store in their respective slots.
 *       After EVT_STREAM_CLOSE the container remains as a QUIC-only tombstone
 *       until reaped; upper-layer slots must be cleared by that event.
 */
struct YAWT_Q_StreamUserData_t {
  uint64_t stream_id;
  void *user_data[YAWT_UD_COUNT];
  UT_hash_handle hh;  // con->streams.userdata, keyed on stream_id
};


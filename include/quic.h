/**
 * @file quic.h
 * @brief QUIC low-level protocol operations, utilities, and event system.
 */

/**
 * @defgroup QUIC QUIC
 * @brief QUIC protocol operations and utilities.
 */


/**
 * @defgroup QUIC_Connection Connection
 * @ingroup QUIC
 * @brief QUIC connection lifecycle, state, and event system types.
 */

/**
 * @defgroup QUIC_Wire Wire
 * @ingroup QUIC
 * @brief QUIC wire-format primitives: varints, packets, frames, and cursors.
 */



/**
 * @defgroup QUIC_FRAME_TYPES Frame Types
 * @ingroup QUIC
 * @brief QUIC frame types and their parsed representations.
 */

/**
 * @defgroup QUIC_Drive Drive Functions
 * @ingroup QUIC
 * @brief Functions the user must call from their event loop to drive the QUIC stack.
 * @details The QUIC library is not self-running. The user owns the event loop
 *          and must call:
 *          - YAWT_q_con_rx() on incoming UDP data
 *          - YAWT_q_con_maintain() on a timer (see YAWT_q_con_get_maint_config())
 *          YAWT_q_con_flush_tx() sends one connection's queued frames without
 *          waiting for that timer. con_rx() already flushes before it returns,
 *          so flush is for sends made outside con_rx().
 *          YAWT_q_con_rx_held() is the same ingress but does not send. Call
 *          YAWT_q_con_flush_tx() after the batch; that builds the ACKs.
 */

/**
 * @defgroup QUIC_Internal Internal
 * @ingroup QUIC
 * @brief Internal QUIC implementation details — not part of the public API.
 */


#pragma once
#include <stdint.h>
#include <stddef.h>
#include <allocnbuffer/slab.h>
#include "quic_types.h"

struct YAWT_Q_Level_Keys;
typedef struct YAWT_Q_Level_Keys_t YAWT_Q_Level_Keys_t;
typedef struct YAWT_Q_Context_t YAWT_Q_Context_t;

/**
 * @ingroup QUIC
 * @brief Process-wide event handler.
 * @note Lifetime: a single global, installed via YAWT_q_con_set_event_handler().
 *       Threading: the QUIC layer is single-threaded (one libev loop). The handler
 *       is invoked synchronously from YAWT_q_con_rx(), YAWT_q_con_flush_tx(),
 *       and YAWT_q_con_maintain(). Nothing here is thread-safe.
 */
typedef void (*YAWT_Q_EventHandler_t)(YAWT_Q_Context_t *con,
                                       YAWT_Q_EventType_t event,
                                       YAWT_Q_EventParam_t param);

// Quic connection initialization goes like this
// Initial -> Handshake -> 1-RTT
// Initial - Establishes header protection key + Client\Server Hello + CIDs
// Handshake - Establishes RTT keys + Handshake messages
// 1-RTT - Application keys
//[IP[UDP[QUICK_PKT[FRAME1[...], FRAME2[...], ...],[QUICK_PKT2.....]]]]
//Loss detection is at the quic packet level, not per frame, uses counter

//UNIMPLEMENTED: Congestion Windows
//UNIMPLEMENTED: Packet coalescing

/**
 * @ingroup QUIC_Wire
 * @brief Read cursor for zero-copy datagram parsing.
 * @note `cursor` advances as bytes are consumed; `data`/`len` are the input buffer.
 *       Errors are STICKY. Once `err` is non-OK, every later decode/parse on this
 *       cursor is a no-op. Transience: pointers handed back point INTO `data`.
 */
typedef struct {
  uint8_t *data;
  size_t len;
  size_t cursor;
  YAWT_Err_t err;
} YAWT_Q_ReadCursor_t;

/**
 * @ingroup QUIC_Wire
 * @brief Generic frame struct for tx_buffer — wire-ready, self-contained.
 * @note Lifetime: produced by the YAWT_q_enqueue_frame_* encoders. The slab item
 *       is this header followed by wire_len encoded bytes. con_rx(), flush_tx(),
 *       and con_maintain() pack those bytes into packets and send them (EVT_TX);
 *       con_maintain() retransmits and expires the item. Owned by the slab for
 *       its lifetime; the enqueuing caller keeps no reference.
 *       Ownership: `wire_data` is borrowed while the enqueue call encodes into a
 *       caller buffer. The copy stored in the slab is not a pointer: the slab
 *       moves items. A reader points at the bytes after the header of the item
 *       it just peeked, and does not follow the stored pointer.
 */
typedef struct {
  YAWT_Q_Frame_Type_t type;
  uint8_t level;  // YAWT_Q_Encryption_Level_t — which packet type to send in

  // STREAM-only: stream ID and plaintext end offset (offset + data_len) for
  // per-frame flow-control admission in _drain_tx. Not wire bytes.
  uint64_t stream_id;
  uint64_t stream_end;

  // Send tracking (maintained by con_maintain's retransmit pass).
  // packet_num is valid unless the frame was never sent:
  // last_sent == 0 && retransmit_count == 0. A timed-out frame has
  // last_sent == 0 with retransmit_count > 0 and keeps its packet_num.
  // The Retry re-arm clears both fields together.
  uint64_t packet_num;
  double last_sent;                 // ev_now() timestamp of last send (0 = needs (re)sending)
  uint32_t retransmit_count;        // retransmits so far; next wait is 4 * SRTT * (count + 1)

  // Wire-encoded frame data. In a slab item the bytes follow this header.
  size_t wire_len;
  uint8_t *wire_data;
} YAWT_Q_WireFrame_t;

/**
 * @internal
 * @brief Header of a tx_buffer item, and the encoded bytes that follow it.
 * @param item Slab item from a peek.
 * @param item_size Size returned with that peek.
 * @param hdr Receives a pointer at the in-place header. May be NULL.
 * @param bytes Receives item + sizeof(header). May be NULL. Not the stored pointer.
 * @return 1 if the item is a header plus wire_len bytes, else 0.
 */
static inline int YAWT_q_wire_item(uint8_t *item, size_t item_size,
                                   YAWT_Q_WireFrame_t **hdr, uint8_t **bytes) {
  if (!item || item_size < sizeof(YAWT_Q_WireFrame_t)) return 0;
  YAWT_Q_WireFrame_t *f = (YAWT_Q_WireFrame_t *)item;
  if (f->wire_len > item_size - sizeof(*f)) return 0;
  if (hdr) *hdr = f;
  if (bytes) *bytes = item + sizeof(*f);
  return 1;
}

/**
 * @ingroup QUIC_Connection
 * @brief STREAM-frame congestion-control state.
 * @note Not flow control. `stream_cwnd` is the maximum number of STREAM frames
 *       with `last_sent != 0`; it starts at 10, grows by one per RTT on
 *       delivery, and halves per RTT on loss. `delivery_ewma` is 4/5 old +
 *       1/5 new over ACK (1.0) and timeout (0.0) samples; it is a memory of
 *       recent delivery, not an input to the window. No pacing, ECN, or
 *       ACK-gap loss detection.
 */
typedef struct {
  double delivery_ewma;     // 1 = recent STREAM frames delivered, 0 = recent timeouts
  uint32_t stream_cwnd;     // max STREAM frames with last_sent != 0
  uint32_t stream_in_flight;  // STREAM frames sent, not yet ACKed
  double last_grow;         // clock at the last window increase; 0 = never
  double last_cut;          // clock at the last window halving; 0 = never
} YAWT_Q_Congestion_t;

/**
 * @ingroup QUIC_Connection
 * @brief Monotonic per-connection counters, RTT, and congestion state.
 * @note Byte meters cover stream body credit only (RFC 9000 §4.5): CRYPTO,
 *       packet headers, and padding never enter them. MAX_* counters count
 *       limit updates: TX counts one per raise queued (retransmits do not
 *       double-count), RX counts every frame processed (retransmits included).
 *       Timestamps use the caller's clock and are 0 until set.
 */
typedef struct {
  // Flow-control byte meters. fc_rx counts the per-stream highest offset plus
  // the gap to a RESET_STREAM final size; fc_tx counts bytes placed in packets.
  uint64_t fc_rx_bytes;
  uint64_t fc_tx_bytes;

  // Flow-control update counters. TX is one per limit raise queued; RX counts
  // every MAX_DATA / MAX_STREAM_DATA frame processed, including no-ops.
  uint64_t max_data_tx;
  uint64_t max_data_rx;
  uint64_t max_stream_data_tx;
  uint64_t max_stream_data_rx;

  // Reordering and retransmission diagnostics.
  uint64_t rx_ooo_pkts;           // fresh PNs accepted below the RX high-water
  uint64_t rx_dup_pkts;           // PNs rejected as duplicate or below the replay window
  uint64_t rx_ooo_stream_frames;  // STREAM frames buffered past rx_next_offset
  uint64_t tx_retransmit_frames;  // frames re-queued by the retransmit timer

  // RFC 9002 §5.3 smoothed RTT, one estimate for the connection. ACK delay is
  // not removed; 0 means no sample yet.
  double smoothed_rtt;

  // STREAM-frame congestion control (not flow control).
  YAWT_Q_Congestion_t cc;

  // RFC 9000 §12.3 packet-number state, indexed by YAWT_Q_Encryption_Level_t.
  uint64_t next_pkt_num_tx[4];   // next TX packet number to send
  uint64_t next_pkt_num_rx[4];   // high-water RX PN + 1; drives PN reconstruction
  // Anti-replay / reorder window: a 128-PN bitmap anchored at rx_pn_win_base.
  // A reordered PN inside the window is accepted once; duplicates and PNs
  // below the window are discarded.
  uint64_t rx_pn_win_a[4];       // bitmap for PNs [base .. base+63]
  uint64_t rx_pn_win_b[4];       // bitmap for PNs [base+64 .. base+127]
  uint64_t rx_pn_win_base[4];    // PN represented by bit0 of rx_pn_win_a[level]
  uint64_t cid_seq_num;     // highest NEW_CONNECTION_ID seq_num seen
  double last_rx;           // clock of last packet received
  double last_tx;           // clock of last packet sent
  double closing_at;        // 0 = not closing, else clock when close period started
} YAWT_Q_ConnectionStats_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode PADDING frames into buf.
 * @param buf Output buffer.
 * @param buf_len Output buffer length.
 * @param pad_len Number of padding bytes to write.
 * @return Bytes written, or negative on error.
 * @note Direct buffer encoder — does NOT touch tx_buffer.
 */
int YAWT_q_encode_frame_padding(uint8_t *buf, size_t buf_len, size_t pad_len);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Copy one STREAM chunk out of scatter/gather buffers.
 * @param iov Scatter/gather buffer array.
 * @param iov_count Number of elements in iov.
 * @param iov_offset Current byte index into the iov array.
 * @param max_chunk_size Maximum bytes to copy into this frame. Must be <= @p out_data_cap.
 * @param stream_id The target stream ID.
 * @param initial_stream_offset The stream offset corresponding to iov[0] byte 0.
 * @param set_fin If nonzero, set FIN on the last chunk (when iov_offset + chunk_len reaches end of iov).
 * @param out Output frame. Fields are filled. @c data points at @p out_data.
 * @param out_data Caller storage for the chunk bytes. May be NULL only when the chunk is empty.
 * @param out_data_cap Bytes available at @p out_data.
 * @param out_iov_offset Receives the updated iov byte index after copying.
 * @return YAWT_Q_OK on success, or an error code.
 * @note Does NOT touch tx_buffer. Caller is responsible for enqueueing the result.
 *       @p out->data is borrowed from @p out_data for the caller's lifetime of that buffer.
 */
YAWT_Err_t YAWT_q_encode_frame_stream(const YAWT_Q_IoVec_t *iov, int iov_count,
                                             size_t iov_offset, size_t max_chunk_size,
                                             uint64_t stream_id, uint64_t initial_stream_offset,
                                             int set_fin,
                                             YAWT_Q_Frame_Stream_t *out,
                                             uint8_t *out_data, size_t out_data_cap,
                                             size_t *out_iov_offset);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a CRYPTO frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param level Encryption level.
 * @param frame The CRYPTO frame to encode.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Ownership: COPIES the encoded frame into con->tx_buffer.
 */
YAWT_Err_t YAWT_q_enqueue_frame_crypto(YAWT_Q_Context_t *con, uint8_t level,
                                             const YAWT_Q_Frame_Crypto_t *frame);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Turn recorded packet numbers into ACK frames.
 * @param con The connection. NULL is an error.
 * @return YAWT_Q_OK, or YAWT_Q_ERR_INVALID_PARAM if @p con is NULL. The first
 *         enqueue error otherwise. A slot that fails keeps its unsent tail.
 * @note Walks the four per-level buffers on @p con. Sorts each and emits one
 *       ACK per contiguous run. A single packet is that same frame with the
 *       first ACK range 0. Does not send. YAWT_q_con_flush_tx() calls this,
 *       and YAWT_q_con_rx() flushes, so callers do not.
 */
YAWT_Err_t YAWT_q_enqueue_frame_ack(YAWT_Q_Context_t *con);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a STREAM frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param frame The STREAM frame to encode. @c data is borrowed for the call.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only. Ownership: copies frame->data into the queued WireFrame.
 */
YAWT_Err_t YAWT_q_enqueue_frame_stream(YAWT_Q_Context_t *con,
                                             const YAWT_Q_Frame_Stream_t *frame);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a PING frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only.
 */
YAWT_Err_t YAWT_q_enqueue_frame_ping(YAWT_Q_Context_t *con);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a CONNECTION_CLOSE frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param level Encryption level.
 * @param error_code The error code.
 * @param frame_type The frame type that triggered the error.
 * @return YAWT_ERR_OK on success, or an error code.
 */
YAWT_Err_t YAWT_q_enqueue_frame_connection_close(YAWT_Q_Context_t *con, uint8_t level,
                                                      uint64_t error_code, uint64_t frame_type);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a PATH_RESPONSE frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param data The 8-byte data to echo back.
 * @return YAWT_ERR_OK on success, or an error code.
 */
YAWT_Err_t YAWT_q_enqueue_frame_path_response(YAWT_Q_Context_t *con, const uint8_t *data);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a DATAGRAM frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param data The datagram payload.
 * @param data_len The datagram payload length.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only. Ownership: copies `data`.
 */
YAWT_Err_t YAWT_q_enqueue_frame_datagram(YAWT_Q_Context_t *con,
                                               const uint8_t *data, size_t data_len);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a HANDSHAKE_DONE frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only.
 */
YAWT_Err_t YAWT_q_enqueue_frame_handshake_done(YAWT_Q_Context_t *con);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a RESET_STREAM frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param stream_id The stream to reset.
 * @param app_error_code Application error code.
 * @param final_size Final byte offset sent on this stream.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only. RFC 9000 §19.4.
 */
YAWT_Err_t YAWT_q_enqueue_frame_reset_stream(YAWT_Q_Context_t *con,
                                                   uint64_t stream_id,
                                                   uint64_t app_error_code,
                                                   uint64_t final_size);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a STOP_SENDING frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param stream_id The stream to stop receiving.
 * @param app_error_code Application error code.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only. RFC 9000 §19.5.
 */
YAWT_Err_t YAWT_q_enqueue_frame_stop_sending(YAWT_Q_Context_t *con,
                                                   uint64_t stream_id,
                                                   uint64_t app_error_code);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a DATA_BLOCKED frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param max_data The connection-level flow control limit we are blocked at.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only. RFC 9000 §19.12.
 */
YAWT_Err_t YAWT_q_enqueue_frame_data_blocked(YAWT_Q_Context_t *con, uint64_t max_data);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a MAX_DATA frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param max_data The new connection-level flow control limit.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only. RFC 9000 §19.9.
 */
YAWT_Err_t YAWT_q_enqueue_frame_max_data(YAWT_Q_Context_t *con, uint64_t max_data);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a STREAM_DATA_BLOCKED frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param stream_id The stream that is blocked.
 * @param max_stream_data The stream-level flow control limit we are blocked at.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only. RFC 9000 §19.13.
 */
YAWT_Err_t YAWT_q_enqueue_frame_stream_data_blocked(YAWT_Q_Context_t *con,
                                                           uint64_t stream_id,
                                                           uint64_t max_stream_data);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a MAX_STREAM_DATA frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param stream_id The stream whose limit is being raised.
 * @param max_stream_data The new stream-level flow control limit.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only. RFC 9000 §19.10.
 */
YAWT_Err_t YAWT_q_enqueue_frame_max_stream_data(YAWT_Q_Context_t *con,
                                                       uint64_t stream_id,
                                                       uint64_t max_stream_data);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a MAX_STREAMS frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param bidi Non-zero for MAX_STREAMS (bidi, 0x12), zero for uni (0x13).
 * @param max_streams The new cumulative limit on streams the peer may open.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only. RFC 9000 §19.11.
 */
YAWT_Err_t YAWT_q_enqueue_frame_max_streams(YAWT_Q_Context_t *con, int bidi, uint64_t max_streams);

struct YAWT_Q_Crypto;
typedef struct YAWT_Q_Crypto_t YAWT_Q_Crypto_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode + encrypt a packet.
 * @param pkt The packet to encode.
 * @param crypto The crypto context. NULL for Retry, which is not encrypted.
 * @param out Caller buffer for the datagram. Overwritten. Not retained.
 * @param out_cap Bytes available at @p out.
 * @return Total wire bytes (including AEAD tag), or negative on error.
 * @warning Transience: @p out is the caller's. An EVT_TX handler must send or
 *          copy it before returning; the next packet in the same drain reuses it.
 */
int YAWT_q_encode_packet(YAWT_Q_Packet_t *pkt,
                          YAWT_Q_Crypto_t *crypto,
                          uint8_t *out, size_t out_cap);

/**
 * @ingroup QUIC_Wire
 * @brief Decode a QUIC varint from cursor.
 * @param rc The read cursor.
 * @param out Output value. If NULL, skips the value (advance only).
 * @note Errors are sticky. SHORT_BUFFER if fewer bytes remain than the varint's encoded length.
 */
void YAWT_q_varint_decode(YAWT_Q_ReadCursor_t *rc, uint64_t *out);

/**
 * @ingroup QUIC_Wire
 * @brief Encode a QUIC varint into buf.
 * @param val The value to encode.
 * @param buf Output buffer.
 * @param len Output buffer length.
 * @param written Pointer to receive the number of bytes written.
 * @return YAWT_ERR_OK on success, or an error code.
 */
YAWT_Err_t YAWT_q_varint_encode(uint64_t val, uint8_t *buf, size_t len,
                                     uint64_t *written);

/**
 * @ingroup QUIC_Wire
 * @brief Reconstruct the full packet number from a truncated on-wire value (RFC 9000 Appendix A).
 * @param largest_pn Largest packet number successfully received in this PN space.
 * @param truncated_pn The truncated packet number read from the wire.
 * @param pn_bytelen Length in bytes of the truncated packet number (1-4).
 * @return The reconstructed full packet number.
 */
uint64_t YAWT_q_decode_pn(uint64_t largest_pn, uint32_t truncated_pn, uint8_t pn_bytelen);

/**
 * @ingroup QUIC_Wire
 * @brief RFC 9000 §12.3 anti-replay / reorder check against a 128-PN sliding window.
 * @param win_a  Bitmap word for PNs [base .. base+63]; bit i ↔ PN base+i.
 * @param win_b  Bitmap word for PNs [base+64 .. base+127]; bit i ↔ PN base+64+i.
 * @param win_base PN represented by bit0 of win_a (anchor). Advanced as the window slides.
 * @param pn The full (reconstructed) packet number to test.
 * @return true if pn was already received (duplicate) or is below the window (too old to
 *         verify) — the caller must discard. false if pn is fresh; it is recorded in the
 *         window as a side effect. Zero-initialized state (all args 0) starts a window at
 *         [0,127], so no explicit init is needed.
 */
bool YAWT_q_pn_duplicate_window_check(uint64_t *win_a, uint64_t *win_b, uint64_t *win_base, uint64_t pn);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief RFC 9000 §17.4 spin value after a new-highest 1-RTT packet.
 * @param role Endpoint role. The server copies @p rx_bit; the client stores its inverse.
 * @param rx_bit Spin bit from that packet (only the low bit is used).
 * @return The value to store and send on later 1-RTT packets. Not a measurement.
 * @note The caller invokes this only for a 1-RTT packet that raised the high-water
 *       packet number. A reorder must not call it. There is no disable path.
 */
uint8_t YAWT_q_spin_on_rx(YAWT_Q_Con_Role_t role, uint8_t rx_bit);

/**
 * @ingroup QUIC_Wire
 * @brief Get the number of bytes needed to encode val as a QUIC varint.
 * @param val The value to check.
 * @return Number of bytes needed, or 0 if val exceeds 62 bits.
 */
size_t YAWT_q_varint_size(uint64_t val);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Parse a QUIC packet from a read cursor.
 * @param rc The read cursor.
 * @param out Output packet struct.
 * @warning Transience: output pointers (payload/raw/token) point INTO rc->data (zero-copy).
 *          Errors are sticky; check rc->err after the call.
 * @note Advances rc->cursor past the parsed packet.
 */
void YAWT_q_parse_packet(YAWT_Q_ReadCursor_t *rc, YAWT_Q_Packet_t *out);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Parse a single frame from the cursor.
 * @param rc The read cursor.
 * @param pkt_type Source packet type (encryption level).
 * @param out Output frame struct.
 * @note Caller loops while rc->cursor < rc->len. `out` is memset, stamped with `pkt_type`,
 *       and pointer fields point INTO rc->data (zero-copy, transient).
 *       Errors are sticky; check rc->err after the call.
 */
void YAWT_q_parse_frame(YAWT_Q_ReadCursor_t *rc, YAWT_Q_Packet_Type_t pkt_type,
                         YAWT_Q_Frame_t *out);

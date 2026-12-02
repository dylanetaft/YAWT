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
 *          and must call these two functions each iteration:
 *          - YAWT_q_con_rx() on incoming UDP data
 *          - YAWT_q_con_maintain() on a timer (see YAWT_q_con_get_maint_config())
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
 *       is invoked synchronously from YAWT_q_con_rx() and YAWT_q_con_maintain().
 *       Nothing here is thread-safe.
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
 * @note Lifetime: produced by the YAWT_q_enqueue_frame_* encoders, which push a
 *       copy into con->tx_buffer (a slab). con_maintain() coalesces these into
 *       packets, sends them (EVT_TX), and retransmits/expires them. Owned by the
 *       slab for its lifetime; the enqueuing caller keeps no reference.
 *       Ownership: `wire_data` is a complete, self-contained copy of the encoded
 *       frame — no pointers into caller memory survive here.
 */
typedef struct {
  YAWT_Q_Frame_Type_t type;
  uint8_t level;  // YAWT_Q_Encryption_Level_t — which packet type to send in

  // STREAM-only: stream ID for per-stream flow control in _flush_connection
  uint64_t stream_id;

  // Send tracking (maintained by con_maintain's retransmit pass)
  uint64_t packet_num;              // PN this was sent in (0 if unsent)
  double last_sent;                 // ev_now() timestamp of last send (0 = needs (re)sending)
  uint32_t retransmit_count;        // attempts so far; drives exponential backoff

  // Wire-encoded frame data
  size_t wire_len;
  uint8_t wire_data[YAWT_Q_MAX_PKT_SIZE];
} YAWT_Q_WireFrame_t;

/**
 * @ingroup QUIC_Connection
 * @brief Connection-level counters and packet number tracking.
 */
typedef struct {
  // Connection flow-control meter (RFC 9000 §4.5/§19.9): stream body bytes
  // ONLY — the MAX_DATA/initial_max_data limit is defined on the sum of
  // stream final sizes. CRYPTO bytes, packet headers, and padding never
  // enter these fields; §4 names the crypto layer's own buffering regime
  // (§7.5) as the control for handshake data. Ungated and never zeroed: a
  // STREAM frame counts whenever it is processed, including 1-RTT data that
  // overtakes the local handshake-completion signal (§19.9 "remembered
  // limits in Early Data" makes the validation seam irrelevant).
  // fc_tx_bytes counts payload at enqueue time, not wire size; the
  // enqueue-vs-send stall is C_BUGS_ADDRESSED.md #3, separate from this.
  uint64_t fc_rx_bytes;  // stream body bytes consumed, largest-offset metering
  uint64_t fc_tx_bytes;  // stream body bytes queued for send
  // Anti-amplification meter (RFC 9000 §8.1): WIRE bytes — headers, CRYPTO,
  // padding, everything on the socket — while the peer's address is
  // unvalidated. Accumulation is self-limiting: both writers are gated on
  // !YAWT_Q_STATE_ADDR_VALIDATED, so the values freeze at validation and
  // remain for observability. Never used for flow control.
  uint64_t amp_rx_bytes; // wire payload bytes received, pre-validation
  uint64_t amp_tx_bytes; // wire bytes sent, pre-validation
  // RFC 9000 Section 12.3 - Counters for each space, indexed by YAWT_Q_Encryption_Level_t
  uint64_t next_pkt_num_tx[4];   // per encryption level: next TX packet number to send
  uint64_t next_pkt_num_rx[4];   // per encryption level: high-water RX PN + 1 (drives PN reconstruction, RFC 9000 App. A); monotonic
  // RFC 9000 §12.3 anti-replay / reorder window per space: a 128-PN bitmap across two words,
  // anchored at rx_pn_win_base[level] (the PN of bit0 of rx_pn_win_a). A reordered PN within
  // the window is accepted once; duplicates and PNs below the window are discarded.
  uint64_t rx_pn_win_a[4];       // bitmap for PNs [base .. base+63]
  uint64_t rx_pn_win_b[4];       // bitmap for PNs [base+64 .. base+127]
  uint64_t rx_pn_win_base[4];    // PN represented by bit0 of rx_pn_win_a[level]
  uint64_t cid_seq_num;     // highest NEW_CONNECTION_ID seq_num seen
  double last_rx;           // ev_now() timestamp of last packet received
  double last_tx;           // ev_now() timestamp of last packet sent
  double closing_at;        // 0 = not closing, else timestamp when close period started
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
 * @brief Encode a STREAM frame from scatter/gather buffers into a BufferedStream.
 * @param iov Scatter/gather buffer array.
 * @param iov_count Number of elements in iov.
 * @param iov_offset Current byte index into the iov array.
 * @param max_chunk_size Maximum bytes to copy into this frame.
 * @param stream_id The target stream ID.
 * @param initial_stream_offset The stream offset corresponding to iov[0] byte 0.
 * @param set_fin If nonzero, set FIN on the last chunk (when iov_offset + chunk_len reaches end of iov).
 * @param out Output buffered stream frame. All frame fields and data are populated.
 * @param out_iov_offset Receives the updated iov byte index after copying.
 * @return YAWT_Q_OK on success, or an error code.
 * @note Does NOT touch tx_buffer. Caller is responsible for enqueueing the result.
 */
YAWT_Err_t YAWT_q_encode_frame_stream(const YAWT_Q_IoVec_t *iov, int iov_count,
                                             size_t iov_offset, size_t max_chunk_size,
                                             uint64_t stream_id, uint64_t initial_stream_offset,
                                             int set_fin,
                                             YAWT_Q_Frame_BufferedStream_t *out,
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
 * @brief Encode an ACK frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param level Encryption level.
 * @param largest_ack Largest acknowledged packet number.
 * @return YAWT_ERR_OK on success, or an error code.
 */
YAWT_Err_t YAWT_q_enqueue_frame_ack(YAWT_Q_Context_t *con, uint8_t level, uint64_t largest_ack);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode a STREAM frame and push to tx_buffer.
 * @param con The QUIC connection.
 * @param frame The STREAM frame to encode.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Level: APPLICATION only. Ownership: copies frame->data into the queued WireFrame.
 */
YAWT_Err_t YAWT_q_enqueue_frame_stream(YAWT_Q_Context_t *con,
                                             const YAWT_Q_Frame_BufferedStream_t *frame);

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

struct YAWT_Q_Crypto;
typedef struct YAWT_Q_Crypto_t YAWT_Q_Crypto_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Encode + encrypt a packet.
 * @param pkt The packet to encode.
 * @param crypto The crypto context.
 * @param out_buf Pointer to receive the output buffer.
 * @return Total wire bytes (including AEAD tag), or negative on error.
 * @warning Transience: *out_buf points to a STATIC internal buffer, overwritten by the
 *          next encode call. Consume/copy it before encoding again.
 */
int YAWT_q_encode_packet(YAWT_Q_Packet_t *pkt,
                          YAWT_Q_Crypto_t *crypto,
                          const uint8_t **out_buf);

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
 * @internal
 * @ingroup QUIC_Internal
 * @brief Smoothed RTT after one ACK (RFC 9002 §5.1 and §5.3). Not a timer input.
 * @param con Connection. Reads and writes smoothed_rtt and largest_acked.
 * @param level Packet-number space of the ACK.
 * @param ack_largest Largest PN named by this ACK.
 * @param frame Ack-eliciting frame the ACK walk already matched for @p ack_largest,
 *        or NULL if that packet had none. Not searched for here.
 * @param now Receive timestamp, same clock as frame->last_sent.
 * @note The stored largest starts at 0, so PN 0 is not a sample. 0 smoothed_rtt
 *       means no estimate yet. Ack delay is not removed. A new largest is
 *       recorded even when this ACK yields no sample.
 */
void YAWT_q_srtt_update(YAWT_Q_Context_t *con, uint8_t level, uint64_t ack_largest,
                        const YAWT_Q_WireFrame_t *frame, double now);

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

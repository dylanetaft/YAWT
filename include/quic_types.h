/**
 * @file quic_types.h
 * @brief Core QUIC data structures, constants, and enums.
 */

/**
 * @brief All QUIC protocol types, constants, and low-level operations.
 */

#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "logger.h"
#include "err.h"
#include <stdbool.h>

/**
 * @ingroup QUIC_Connection
 * @brief Forward declaration for peer address.
 */
struct YAWT_Q_PeerAddr;
typedef struct YAWT_Q_PeerAddr_t YAWT_Q_PeerAddr_t;

/**
 * @ingroup QUIC_Internal
 * @brief Forward declaration for per-stream user data container.
 * @note Full definition in impl/quic_types.h.
 */
typedef struct YAWT_Q_StreamUserData_t YAWT_Q_StreamUserData_t;

#define YAWT_Q_MAX_PKT_SIZE 1350  /**< Maximum QUIC packet size */
#define YAWT_Q_CID_LEN 20  /**< Maximum Connection ID length */
#define YAWT_Q_MAX_BUFFER_ACK 64  /**< Held ACK packet numbers per encryption level */

/**
 * @ingroup QUIC_Connection
 * @brief Packet numbers accepted but not yet turned into an ACK frame.
 * @note One encryption level. The connection carries four of these, index 0..3.
 *       Not caller-allocated. con_rx() and con_rx_held() append here;
 *       YAWT_q_enqueue_frame_ack2() sorts, enqueues, and clears. num_pkts is 0
 *       when the slot is empty.
 */
typedef struct YAWT_Q_ACKBuf_t {
  uint64_t pktnums[YAWT_Q_MAX_BUFFER_ACK];
  uint32_t num_pkts;
} YAWT_Q_ACKBuf_t;

#define YAWT_Q_LONG_HDR_OVERHEAD  69  /**< Worst-case long header overhead (header + PN + AEAD tag) */
#define YAWT_Q_SHORT_HDR_OVERHEAD 41  /**< Worst-case short header overhead (header + PN + AEAD tag) */

#define YAWT_Q_MAX_FRAME_PAYLOAD_LONG  (YAWT_Q_MAX_PKT_SIZE - YAWT_Q_LONG_HDR_OVERHEAD)  /**< Max frame data that can safely fit in a long header packet */
#define YAWT_Q_MAX_FRAME_PAYLOAD_SHORT (YAWT_Q_MAX_PKT_SIZE - YAWT_Q_SHORT_HDR_OVERHEAD)  /**< Max frame data that can safely fit in a short header packet */

/**
 * @ingroup QUIC_Connection
 * @brief QUIC Connection ID.
 */
typedef struct YAWT_Q_Cid_t {
  uint8_t id[20];
  uint8_t len;
} YAWT_Q_Cid_t;


/**
 * @internal
 * @ingroup QUIC_Internal_Internal
 * @brief Set a Connection ID.
 * @param dst Destination CID struct.
 * @param id Source byte array.
 * @param len Length of the source byte array. Must be <= 20 (RFC 9000 §5.1).
 * @return YAWT_Q_OK, or YAWT_Q_ERR_CID_TOO_LONG if len is illegal.
 * @note Over-long CIDs are rejected, never truncated: a length byte above 20
 *       is a protocol violation, and copying it into the 20-byte id[] would
 *       read past the source. On rejection dst is left untouched.
 */
static inline YAWT_Err_t YAWT_q_cid_set(YAWT_Q_Cid_t *dst, const uint8_t *id, uint8_t len) {
  if (len > sizeof(dst->id)) {
    YAWT_LOG(YAWT_LOG_ERROR, "CID length %u exceeds max %u, rejecting",
             len, (unsigned)sizeof(dst->id));
    return YAWT_Q_ERR_CID_TOO_LONG;
  }
  dst->len = len;
  memcpy(dst->id, id, len);
  return YAWT_Q_OK;
}

/**
 * @internal
 * @ingroup QUIC_Internal_Internal
 * @brief Format a CID as a hex string.
 * @param cid The Connection ID to format.
 * @return Pointer to a static buffer containing the hex string (not thread-safe).
 */
static inline const char *YAWT_q_cid_to_hex(const YAWT_Q_Cid_t *cid) {
  static char buf[41];
  memset(buf, 0, sizeof(buf));
  for (uint8_t i = 0; i < cid->len && i < 20; i++) {
    sprintf(buf + 2 * i, "%02x", cid->id[i]);
  }
  return buf;
}

/**
// * @internal
// * @ingroup QUIC_Internal_Internal
// * @brief Format a binary blob as a hex string.
// * @param data Pointer to the binary data.
// * @param len Length of the binary data.
// * @return Pointer to a static buffer containing the hex string (not thread-safe).
 */
static inline const char *YAWT_q_blob_to_hex(const uint8_t *data, size_t len) {
  static char buf[YAWT_Q_MAX_PKT_SIZE * 2 + 1];
  memset(buf, 0, sizeof(buf));
  for (size_t i = 0; i < len && i < YAWT_Q_MAX_PKT_SIZE; i++) {
    sprintf(buf + 2 * i, "%02x", data[i]);
  }
  return buf;
}

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief QUIC packet types (all 5 forms).
 * @note Long-header forms match the 2-bit long-packet type field (RFC 9000 §17.2).
 *       1-RTT has no encoded type bits (short header); 0xFF is an in-memory sentinel.
 */
typedef enum {
  YAWT_Q_PKT_TYPE_INITIAL   = 0x00,
  YAWT_Q_PKT_TYPE_0RTT      = 0x01,
  YAWT_Q_PKT_TYPE_HANDSHAKE = 0x02,
  YAWT_Q_PKT_TYPE_RETRY     = 0x03,
  YAWT_Q_PKT_TYPE_1RTT      = 0xFF
} YAWT_Q_Packet_Type_t;

/**
 * @ingroup QUIC
 * @brief QUIC connection states (RFC 9000 §10.2). Bitwise flags.
 */
typedef enum {
  YAWT_Q_STATE_OPEN                = 0x00,
  YAWT_Q_STATE_SELF_CLOSE_CLOSING  = 0x01,
  YAWT_Q_STATE_PEER_CLOSE_DRAINING = 0x02,
  YAWT_Q_STATE_ADDR_VALIDATED      = 0x04,  // RFC 9000 §8.1: peer address validated
} YAWT_Q_ConnState_t;

/**
 * @ingroup QUIC
 * @brief QUIC endpoint role.
 */
typedef enum {
  YAWT_Q_ROLE_CLIENT = 0,
  YAWT_Q_ROLE_SERVER = 1,
} YAWT_Q_Con_Role_t;

/**
 * @ingroup QUIC
 * @brief QUIC stream types (RFC 9000).
 */
typedef enum {
  YAWT_Q_C_BIDI = 0x00,
  YAWT_Q_S_BIDI = 0x01,
  YAWT_Q_C_UNI = 0x02,
  YAWT_Q_S_UNI = 0x03
} YAWT_Q_Stream_Type_t;

/**
 * @ingroup QUIC
 * @brief QUIC frame types.
 */
typedef enum {
  YAWT_Q_FRAME_PADDING = 0x00,
  YAWT_Q_FRAME_PING = 0x01,
  YAWT_Q_FRAME_ACK = 0x02,
  YAWT_Q_FRAME_ACK_ECN = 0x03,
  YAWT_Q_FRAME_RESET_STREAM = 0x04,
  YAWT_Q_FRAME_STOP_SENDING = 0x05,
  YAWT_Q_FRAME_CRYPTO = 0x06,
  YAWT_Q_FRAME_NEW_TOKEN = 0x07,
  YAWT_Q_FRAME_STREAM = 0x08, //0b00001000 - 0b00011111
  YAWT_Q_FRAME_MAX_DATA = 0x10,
  YAWT_Q_FRAME_MAX_STREAM_DATA = 0x11,
  YAWT_Q_FRAME_MAX_STREAMS_BIDI = 0x12,
  YAWT_Q_FRAME_MAX_STREAMS_UNI = 0x13,
  YAWT_Q_FRAME_DATA_BLOCKED = 0x14,
  YAWT_Q_FRAME_STREAM_DATA_BLOCKED = 0x15,
  YAWT_Q_FRAME_STREAMS_BLOCKED_BIDI = 0x16,
  YAWT_Q_FRAME_STREAMS_BLOCKED_UNI = 0x17,
  YAWT_Q_FRAME_NEW_CONNECTION_ID = 0x18,
  YAWT_Q_FRAME_RETIRE_CONNECTION_ID = 0x19,
  YAWT_Q_FRAME_PATH_CHALLENGE = 0x1a,
  YAWT_Q_FRAME_PATH_RESPONSE = 0x1b,
  YAWT_Q_FRAME_CONNECTION_CLOSE = 0x1c,
  YAWT_Q_FRAME_CONNECTION_CLOSE_APP = 0x1d,
  YAWT_Q_FRAME_HANDSHAKE_DONE = 0x1e,
  // RFC 9221 §5 — DATAGRAM extension (not in RFC 9000 core)
  YAWT_Q_FRAME_DATAGRAM      = 0x30,  // no length field, extends to end of packet
  YAWT_Q_FRAME_DATAGRAM_LEN  = 0x31   // has length field
} YAWT_Q_Frame_Type_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief QUIC long packet types.
 */
typedef enum {
  YAWT_Q_PKT_INITIAL = 0x00,
  YAWT_Q_PKT_0RTT = 0x01,
  YAWT_Q_PKT_HANDSHAKE = 0x02,
  YAWT_Q_PKT_RETRY = 0x03
} YAWT_Q_Long_Packet_Type_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Decoded Retry token plaintext.
 * @note Stack-only: sealed on send, opened on the retried Initial, then discarded.
 *       The connection keeps the CIDs, not this struct. The bound peer address is
 *       not a member: seal copies the caller's opaque bytes, and open compares
 *       them to the peer it was given.
 */
typedef struct {
  double issued;       /* caller now at seal; not unix time */
  YAWT_Q_Cid_t odcid;  /* Destination Connection ID of the first Initial */
  YAWT_Q_Cid_t scid;   /* Source Connection ID advertised in the Retry */
} YAWT_Q_RetryToken_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Outcome of opening a token carried on an inbound Initial.
 * @note The server branches on this: mint a fresh Retry, accept the connection,
 *       or send one stateless INVALID_TOKEN close and stop. RFC 9000 §8.1.2 /
 *       §8.1.3. That close creates no connection and enters no closing period.
 */
typedef enum {
  YAWT_Q_RETRY_TOKEN_EMPTY = 0, /* no token, or one too short to classify: send a Retry */
  YAWT_Q_RETRY_TOKEN_VALID,     /* our Retry token, opened cleanly: accept the connection */
  YAWT_Q_RETRY_TOKEN_INVALID,   /* our Retry token type, but failed a check: INVALID_TOKEN */
  YAWT_Q_RETRY_TOKEN_OTHER      /* not minted here (e.g. future NEW_TOKEN): send a Retry */
} YAWT_Q_RetryToken_Result_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Flat packet struct — all packet types collapsed into one.
 * @warning Transience: when produced by YAWT_q_parse_packet, the pointer fields below
 * (payload, raw, and extra.*.token) borrow INTO the input datagram buffer.
 * They are valid only while that buffer is. Decrypt happens in-place on those bytes.
 * Do not retain these pointers beyond the current parse scope.
 */
typedef struct {
  YAWT_Q_Packet_Type_t type;

  /** Header fields (all packet types) */
  uint32_t version;
  YAWT_Q_Cid_t dest_cid;
  YAWT_Q_Cid_t src_cid;

  /** Encrypted packet fields (not Retry) */
  uint8_t reserved;
  uint8_t reserved_zero;
  uint8_t packet_number_length;
  uint64_t packet_num;
  uint8_t *payload;
  size_t payload_len;

  // Crypto support
  uint8_t *raw;                // pointer to byte 0 in datagram buffer
  size_t pn_offset;            // byte offset of PN from raw

  /** Type-specific extras */
  union {
    struct {
      uint64_t token_len;
      uint8_t *token;
      /* Send-only. 0 (the memset default) pads an Initial datagram to 1200.
       * Set to skip that pad: a server CONNECTION_CLOSE Initial is not
       * ack-eliciting, so §14.1 does not require it. */
      uint8_t omit_min_padding;
    } initial;
    struct {
      uint8_t spin_bit;
      uint8_t key_phase;
    } one_rtt;
    struct {
      uint64_t token_len;
      uint8_t *token;
      uint8_t retry_integrity_tag[16]; /* filled by parse; encode computes its own */
      /* Send-only. Not a Retry header field. The integrity tag covers this
       * original Destination Connection ID plus the encoded packet without the
       * tag (RFC 9001 §5.8). Parse leaves it zero. */
      YAWT_Q_Cid_t odcid;
    } retry;
  } extra;
} YAWT_Q_Packet_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief ACK frame (0x02).
 */
typedef struct {
  uint64_t largest_ack;
  uint64_t ack_delay;
  uint64_t ack_range_count;
  uint64_t first_ack_range;
  /** @warning Transience: Pointer into raw packet data. Do not retain. */
  uint8_t *ranges;
} YAWT_Q_Frame_ACK_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief ACK Range field.
 */
typedef struct {
  uint64_t gap;
  uint64_t ack_range_len;
} YAWT_Q_ACK_Range_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief ACK with ECN Counts frame (0x03).
 * @note RFC 9000 Figure 25: ACK (0x02) and ACK_ECN (0x03) share the leading
 *       fields and the ACK ranges; the three ECN counts trail the ranges. The
 *       ACK is therefore nested instead of duplicated, so one parse and range
 *       validation path covers both frame types.
 */
typedef struct {
  YAWT_Q_Frame_ACK_t ack;
  uint64_t ect0_count;    /**< Parsed, unused: YAWT has no ECN support. */
  uint64_t ect1_count;
  uint64_t ecn_ce_count;
} YAWT_Q_Frame_ACK_ECN_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief RESET_STREAM frame (0x04).
 */
typedef struct {
  uint64_t stream_id;
  uint64_t app_error_code;
  uint64_t final_size;
} YAWT_Q_Frame_Reset_Stream_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief STOP_SENDING frame (0x05).
 */
typedef struct {
  uint64_t stream_id;
  uint64_t app_error_code;
} YAWT_Q_Frame_Stop_Sending_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief CRYPTO frame (0x06).
 */
typedef struct {
  uint64_t offset;
  uint64_t len;
  /** @warning Transience: Borrowed pointer into the input datagram buffer. Do not retain. */
  uint8_t *data;
} YAWT_Q_Frame_Crypto_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief NEW_TOKEN frame (0x07).
 */
typedef struct {
  uint64_t token_len;
  /** @warning Transience: Borrowed pointer into the input datagram buffer. Do not retain. */
  uint8_t *token;
} YAWT_Q_Frame_New_Token_t;



/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Per-stream flow control limits.
 */
typedef struct {
  uint64_t tx_max_data;
  uint64_t rx_max_data;
} YAWT_Q_StreamFC_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Stream state flags (bitwise enum).
 * @note RFC 9000 §3.1/3.2: TX and RX are independent state machines.
 *       If the metadata exists, both directions are active by default.
 *       These flags track *why* a direction terminated.
 */
typedef enum {
  YAWT_Q_STREAM_FIN_SENT         = 0x01,  // We sent FIN → TX Data Sent state
  YAWT_Q_STREAM_RESET_SENT       = 0x02,  // We sent RESET_STREAM → TX Reset Sent state
  YAWT_Q_STREAM_STOPPED_RECEIVED = 0x04,  // We received STOP_SENDING → TX terminated by peer
  YAWT_Q_STREAM_FIN_RECEIVED     = 0x08,  // FIN delivered in order → RX Data Recvd state
  YAWT_Q_STREAM_RESET_RECEIVED   = 0x10,  // We received RESET_STREAM → RX Reset Recvd state
  YAWT_Q_STREAM_STOPPED_SENT     = 0x20,  // We sent STOP_SENDING → RX terminated by us
  YAWT_Q_STREAM_TX_BLOCKED_SENT  = 0x40,  // edge-trigger: sent STREAM_DATA_BLOCKED for this stream
  YAWT_Q_STREAM_TX_THRESHOLD_SENT = 0x80, // edge-trigger: sent STREAM_TX alert for the current limit
  /* RFC 9000 §3.2 RX Size Known: a FIN or RESET_STREAM has fixed rx_final_size.
   * A FIN can arrive ahead of a gap, so this is set before FIN_RECEIVED. */
  YAWT_Q_STREAM_RX_SIZE_KNOWN    = 0x100,
} YAWT_Q_StreamState_t;



/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief STREAM frame (0x08-0x0f).
 * @note Low 3 bits of frame type: OFF(0x04) LEN(0x02) FIN(0x01).
 */
typedef struct YAWT_Q_Frame_Stream_t {
  uint8_t off;
  uint8_t len_present;
  uint8_t fin;
  uint64_t stream_id;
  YAWT_Q_Stream_Type_t stream_type;
  uint64_t offset;
  uint64_t data_len;
  /** @warning Transience: ALWAYS a borrowed pointer. Into the UDP datagram buffer during parse, 
   * or into the owning BufferedStream's data[] during delivery. Never owned, never retain 
   * past the current call/event. To keep bytes, copy them. */
  uint8_t *data;
} YAWT_Q_Frame_Stream_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief A STREAM frame plus the storage its .frame.data points at.
 * @note Used when a frame must outlive the input datagram (out-of-order RX buffering 
 * and TX queuing). bf->data is the OWNED inline copy. bf->frame.data is the borrowed 
 * pointer, set to point at bf->data when buffered.
 */
typedef struct YAWT_Q_Frame_BufferedStream_t {
  YAWT_Q_Frame_Stream_t frame;
  uint8_t data[YAWT_Q_MAX_PKT_SIZE];  // owned copy; frame.data points here when buffered
} YAWT_Q_Frame_BufferedStream_t;

/**
 * @ingroup QUIC
 * @brief Scatter/gather buffer element for sending.
 */
typedef struct {
  const uint8_t *buf;
  size_t len;
} YAWT_Q_IoVec_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief MAX_DATA frame (0x10).
 */
typedef struct {
  uint64_t max_data;
} YAWT_Q_Frame_Max_Data_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief MAX_STREAM_DATA frame (0x11).
 */
typedef struct {
  uint64_t stream_id;
  uint64_t max_stream_data;
} YAWT_Q_Frame_Max_Stream_Data_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief MAX_STREAMS frame (0x12 bidi, 0x13 uni).
 */
typedef struct {
  uint64_t max_streams;
} YAWT_Q_Frame_Max_Streams_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief DATA_BLOCKED frame (0x14).
 */
typedef struct {
  uint64_t max_data;
} YAWT_Q_Frame_Data_Blocked_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief STREAM_DATA_BLOCKED frame (0x15).
 */
typedef struct {
  uint64_t stream_id;
  uint64_t max_stream_data;
} YAWT_Q_Frame_Stream_Data_Blocked_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief STREAMS_BLOCKED frame (0x16 bidi, 0x17 uni).
 */
typedef struct {
  uint64_t max_streams;
} YAWT_Q_Frame_Streams_Blocked_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief NEW_CONNECTION_ID frame (0x18).
 */
typedef struct {
  uint64_t seq_num;
  uint64_t retire_prior_to;
  YAWT_Q_Cid_t cid;
  uint8_t stateless_reset_token[16];
} YAWT_Q_Frame_New_Connection_ID_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief RETIRE_CONNECTION_ID frame (0x19).
 */
typedef struct {
  uint64_t seq_num;
} YAWT_Q_Frame_Retire_Connection_ID_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief PATH_CHALLENGE frame (0x1a).
 */
typedef struct {
  uint8_t data[8];
} YAWT_Q_Frame_Path_Challenge_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief PATH_RESPONSE frame (0x1b).
 */
typedef struct {
  uint8_t data[8];
} YAWT_Q_Frame_Path_Response_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief CONNECTION_CLOSE frame (0x1c, QUIC layer).
 */
typedef struct {
  uint64_t error_code;
  uint64_t frame_type;
  uint64_t reason_phrase_len;
  /** @warning Transience: Borrowed pointer into the input datagram buffer. Do not retain. */
  uint8_t *reason_phrase;
} YAWT_Q_Frame_Connection_Close_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief CONNECTION_CLOSE frame (0x1d, application layer).
 */
typedef struct {
  uint64_t error_code;
  uint64_t reason_phrase_len;
  /** @warning Transience: Borrowed pointer into the input datagram buffer. Do not retain. */
  uint8_t *reason_phrase;
} YAWT_Q_Frame_Connection_Close_App_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief DATAGRAM frame (0x30-0x31, RFC 9221).
 * @note Low bit: LEN(0x01) — if set, length varint is present.
 */
typedef struct {
  uint8_t len_present;
  uint64_t len;
  /** @warning Transience: Borrowed pointer into the input datagram buffer. Do not retain. */
  uint8_t *dataptr;
} YAWT_Q_Frame_Datagram_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief Parsed frame — returned by YAWT_q_parse_frame.
 */
typedef struct {
  YAWT_Q_Frame_Type_t type;
  YAWT_Q_Packet_Type_t pkt_type;
  union {
    YAWT_Q_Frame_ACK_t ack;
    YAWT_Q_Frame_ACK_ECN_t ack_ecn;
    YAWT_Q_Frame_Reset_Stream_t reset_stream;
    YAWT_Q_Frame_Stop_Sending_t stop_sending;
    YAWT_Q_Frame_Crypto_t crypto;
    YAWT_Q_Frame_New_Token_t new_token;
    YAWT_Q_Frame_Stream_t stream;
    YAWT_Q_Frame_Connection_Close_t connection_close;
    YAWT_Q_Frame_Connection_Close_App_t connection_close_app;
    YAWT_Q_Frame_New_Connection_ID_t new_connection_id;
    YAWT_Q_Frame_Retire_Connection_ID_t retire_connection_id;
    YAWT_Q_Frame_Max_Data_t max_data;
    YAWT_Q_Frame_Max_Stream_Data_t max_stream_data;
    YAWT_Q_Frame_Max_Streams_t max_streams;
    YAWT_Q_Frame_Path_Challenge_t path_challenge;
    YAWT_Q_Frame_Path_Response_t path_response;
    YAWT_Q_Frame_Datagram_t datagram;
    YAWT_Q_Frame_Data_Blocked_t data_blocked;
    YAWT_Q_Frame_Stream_Data_Blocked_t stream_data_blocked;
    YAWT_Q_Frame_Streams_Blocked_t streams_blocked;  // 0x16 bidi and 0x17 uni share it
  };
} YAWT_Q_Frame_t;

/**
 * @ingroup QUIC_FRAME_TYPES
 * @brief A CRYPTO frame plus the storage its .frame.crypto.data points at.
 * @note Used when a frame must outlive the input datagram (out-of-order RX buffering).
 * bf->data is the OWNED inline copy. bf->frame.crypto.data is the borrowed pointer, set to
 * point at bf->data when buffered.
 */
typedef struct YAWT_Q_Frame_BufferedCrypto_t {
  YAWT_Q_Frame_t frame;  // full frame; access pkt_type via frame.pkt_type, crypto via frame.crypto
  uint8_t data[YAWT_Q_MAX_PKT_SIZE];  // owned copy; frame.crypto.data points here when buffered
} YAWT_Q_Frame_BufferedCrypto_t;

/**
 * @ingroup QUIC
 * @brief User data slot identifiers for YAWT_q_con_{set,get}_user_data.
 * @note Each protocol layer uses its own slot to avoid collisions. The QUIC
 *       layer never dereferences any slot — storage is opaque void*.
 *       Per-stream slots mirror this pattern in YAWT_Q_StreamUserData_t.
 */
typedef enum {
  YAWT_UD_APP  = 0,  /**< Application-specific data */
  YAWT_UD_QUIC = 1,  /**< QUIC stream metadata (YAWT_Q_Stream_t*, per-stream only) */
  YAWT_UD_H3   = 2,  /**< HTTP/3 stream (YAWT_H3_Stream_t*, per-stream) or connection (YAWT_H3_Context_t*, per-connection) */
  YAWT_UD_WT   = 3,  /**< WebTransport context (YAWT_WT_Context_t*) */
  YAWT_UD_COUNT     /**< Number of user data slots (array size sentinel) */
} YAWT_Q_UserDataSlot_t;

/**
 * @ingroup QUIC
 * @brief QUIC event taxonomy.
 * @note New events extend this enum AND add a matching `P_<eventtype>` substruct
 * to YAWT_Q_EventParam_t below. The 1:1 mapping between enum suffix and union
 * member name is part of the contract.
 */
typedef enum {
  /**
   * @brief Handshake completed successfully.
   * The QUIC connection is now established and ready for data exchange.
   * Peer flow control limits are now active.
   */
  YAWT_Q_EVT_CONNECTED,

  /**
   * @brief Stream data received from peer.
   * Delivered in-order with gap-free offsets. Out-of-order data is buffered
   * internally and delivered when gaps are filled. Check frame->fin to detect
   * stream closure. A stream ended by a separate empty FIN frame (no data,
   * fin set, RFC 9000 §19.8) is delivered as a zero-length frame with fin
   * set, after all preceding data, exactly once.
   */
  YAWT_Q_EVT_STREAM,

  /**
   * @brief Unreliable datagram received from peer (RFC 9221).
   * No ordering or delivery guarantees. May be dropped under congestion.
   */
  YAWT_Q_EVT_DATAGRAM,

  /**
   * @brief Connection is closing.
   * Emitted once during teardown after idle timeout, peer-initiated close,
   * or local close request. The connection object will be freed shortly after.
   */
  YAWT_Q_EVT_CLOSE,

  /**
   * @brief Packet transmitted to peer.
   * Diagnostic event for logging/monitoring. Provides the wire bytes sent.
   */
  YAWT_Q_EVT_TX,

  /**
   * @brief Peer abruptly terminated a stream (sent RESET_STREAM).
   * The peer is done sending on this stream. Any buffered out-of-order data
   * is discarded. Check app_error_code for the reason.
   */
  YAWT_Q_EVT_STREAM_RESET,

  /**
   * @brief Peer requested we stop sending on a stream (sent STOP_SENDING).
   * The peer no longer wants to receive data on this stream. We SHOULD respond
   * with RESET_STREAM (handled automatically by YAWT). Check app_error_code.
   */
  YAWT_Q_EVT_STREAM_STOP_SENDING,

  /**
   * @brief Flow control window pressure on our RX or our TX side.
   * RX/TX are from OUR point of view: RX = data coming in (limit we advertise),
   * TX = data going out (limit the peer advertises). Fired when:
   * - Our RX consumption reaches fc_threshold_percent of the advertised limit,
   *   or the peer sent DATA_BLOCKED / STREAM_DATA_BLOCKED (it is stopped by our
   *   advertised limit). Both fire STREAM_RX/CONN_RX with our RX counters.
   *   App may call YAWT_q_con_set_stream_rx_limit() or YAWT_q_con_set_conn_rx_limit()
   *   to raise the limit; the library also auto-increases by fc_auto_increase_factor.
   * - Our TX sent high-water reaches fc_threshold_percent of the peer's
   *   advertised limit (STREAM_TX/CONN_TX). Informational: only the peer can
   *   raise that limit. Fired at most once per advertised limit; a MAX_DATA /
   *   MAX_STREAM_DATA that moves the threshold above the sent high-water
   *   re-arms it. Retransmitted bytes consume no new credit and never fire it.
   * Check the type field in YAWT_Q_FlowControlInfo_t to determine the trigger.
   */
  YAWT_Q_EVT_FLOW_CONTROL,

  /**
   * @brief A stream reached its terminal state, or the connection is closing.
   * Fired when both directions are finished (our FIN/RESET_STREAM has been
   * acknowledged), and for every still-live (open or reserved) stream at
   * connection teardown (before EVT_CLOSE). Upper layers must free their
   * per-stream slot and set it to NULL. The
   * YAWT_Q_StreamUserData_t container then remains internally as a QUIC-only
   * tombstone for a short grace period, to absorb late frames; it is freed at
   * reap. Do not retain stream_ud.
   */
  YAWT_Q_EVT_STREAM_CLOSE,
} YAWT_Q_EventType_t;

/**
 * @ingroup QUIC
 * @brief Flow control threshold type for EVT_FLOW_CONTROL.
 * @note RX/TX name OUR window: RX = we are receiving, bounded by the limit we
 *       advertise; TX = we are sending, bounded by the peer's limit.
 *       - STREAM_RX: Our per-stream RX window is running low — our RX
 *                    consumption reached fc_threshold_percent of the advertised
 *                    limit, or the peer sent STREAM_DATA_BLOCKED. App may call
 *                    YAWT_q_con_set_stream_rx_limit() or library auto-increases.
 *       - CONN_RX: Same, connection level: our RX consumption reached the
 *                  threshold, or the peer sent DATA_BLOCKED. App may call
 *                  YAWT_q_con_set_conn_rx_limit() or library auto-increases.
 *       - STREAM_TX: Our TX consumption on a stream reached fc_threshold_percent
 *                    of the peer's advertised limit. Informational — only the
 *                    peer can raise it. Once per limit; a limit increase that
 *                    moves the threshold above tx_sent_offset re-arms it.
 *       - CONN_TX: Our connection-level TX consumption reached
 *                  fc_threshold_percent of the peer's advertised max_data.
 *                  Informational. Once per limit, re-armed by MAX_DATA.
 */
typedef enum {
  YAWT_Q_FC_UNSET = 0x0,
  YAWT_Q_FC_STREAM_RX,
  YAWT_Q_FC_STREAM_TX,
  YAWT_Q_FC_CONN_RX,
  YAWT_Q_FC_CONN_TX,
} YAWT_Q_FlowControlType_t;

/**
 * @ingroup QUIC
 * @brief Flow control threshold info passed to EVT_FLOW_CONTROL handler.
 */
typedef struct {
  YAWT_Q_FlowControlType_t type;
  uint64_t stream_id;
  uint64_t current_limit;
  uint64_t consumed;
} YAWT_Q_FlowControlInfo_t;

/**
 * @ingroup QUIC
 * @brief Per-event parameters.
 * @warning Transience: ALL pointers in this union are valid ONLY for the duration
 * of the handler call. They reference internal/transient storage (the input datagram
 * buffer, a slab item, or an encode scratch buffer) that the QUIC layer reuses
 * immediately after the handler returns. Copy anything you need to retain.
 */
typedef union {
  struct { } P_EVT_CONNECTED;

  struct {
    const YAWT_Q_Frame_Stream_t *frame;
    YAWT_Q_StreamUserData_t *stream_ud;
  } P_EVT_STREAM;

  struct {
    const uint8_t *data;
    size_t len;
  } P_EVT_DATAGRAM;

  struct {
    uint64_t error_code;
    const char *reason;           // null-terminated, bounded
  } P_EVT_CLOSE;

  struct {
    const uint8_t *buf;
    size_t len;
    const YAWT_Q_PeerAddr_t *peer;
    void *endpoint_user_data;     // copied from YAWT_Q_Endpoint_t.user_data
  } P_EVT_TX;

  struct {
    uint64_t stream_id;
    uint64_t app_error_code;
    uint64_t final_size;
    YAWT_Q_StreamUserData_t *stream_ud;   // valid during the event; do not retain
  } P_EVT_STREAM_RESET;

  struct {
    uint64_t stream_id;
    uint64_t app_error_code;
    YAWT_Q_StreamUserData_t *stream_ud;   // valid during the event; do not retain
  } P_EVT_STREAM_STOP_SENDING;

  struct {
    const YAWT_Q_FlowControlInfo_t *info;
    YAWT_Q_StreamUserData_t *stream_ud;   // NULL for connection-level FC events
  } P_EVT_FLOW_CONTROL;

  struct {
    uint64_t stream_id;
    YAWT_Q_StreamUserData_t *stream_ud;   // tombstone after return; clear slots, do not retain
  } P_EVT_STREAM_CLOSE;
} YAWT_Q_EventParam_t;

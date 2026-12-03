/**
 * @file retry.h
 * @brief Stateless Retry: address-validation tokens and Retry-packet integrity
 *        (RFC 9000 §8.1.2, RFC 9001 §5.8).
 * @note Internal to the QUIC layer. The client only stores and echoes the token
 *       bytes; it never holds the sealing key. The token key is process-wide —
 *       one secret for every listener, so it cannot live on a connection (the
 *       whole point of Retry is to forget the connection).
 */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include "quic_types.h"

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Decoded Retry token plaintext. Stack-only: sealed on send, opened on
 *        the retried Initial, then discarded — the connection keeps the CIDs,
 *        not this struct. The bound peer address is not a member: seal copies
 *        the caller's opaque bytes, and open compares them to the peer it was
 *        given.
 */
typedef struct {
  double   issued;      /* caller now at seal; not unix time */
  YAWT_Q_Cid_t odcid;   /* Destination Connection ID of the first Initial */
  YAWT_Q_Cid_t scid;    /* Source Connection ID we advertised in the Retry */
} YAWT_Q_RetryToken_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Outcome of opening a token carried on an inbound Initial.
 * @note The server branches on this: mint a fresh Retry, accept the connection,
 *       or reject with INVALID_TOKEN. RFC 9000 §8.1.2 / §8.1.3.
 */
typedef enum {
  YAWT_Q_RETRY_TOKEN_EMPTY = 0, /* no token (or one too short to classify): send a Retry */
  YAWT_Q_RETRY_TOKEN_VALID,     /* our Retry token, opened cleanly: accept the connection */
  YAWT_Q_RETRY_TOKEN_INVALID,   /* our Retry token type, but failed a check: INVALID_TOKEN */
  YAWT_Q_RETRY_TOKEN_OTHER      /* a token not minted here (e.g. future NEW_TOKEN): send a Retry */
} YAWT_Q_RetryToken_Result_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Get the process-wide Retry token key, drawing it on first use.
 * @return 16-byte AES-128-GCM key, or NULL if the RNG failed.
 * @note Lazily initialized behind a function-local flag (single-threaded stack,
 *       one libev loop). A failed draw is not cached: the next call retries.
 */
const uint8_t *YAWT_q_retry_key(void);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Seal a Retry token: type byte || 12-byte nonce || AES-128-GCM(...) || tag.
 * @param tok   Plaintext; only odcid and scid are read here.
 * @param peer  Datagram source address to bind, as opaque bytes. Not inspected.
 *              NULL, a NULL addr, or a zero length leaves the token unbound.
 *              Longer than 255 bytes is rejected.
 * @param now   Caller time, the same value later passed to open. Stamped into
 *              the token. Not unix time, and not read from a clock here. A
 *              non-finite value is rejected.
 * @param out   Output buffer.
 * @param out_len In: capacity; out: bytes written.
 * @return 0 on success, negative on error.
 * @note The type byte 0x01 sits OUTSIDE the AEAD so a Retry token is
 *       distinguishable from a future NEW_TOKEN without the key (RFC 9000 §8.1.1).
 */
int YAWT_q_retry_token_seal(const YAWT_Q_RetryToken_t *tok, const YAWT_Q_PeerAddr_t *peer,
                            double now, uint8_t *out, size_t *out_len);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Open and classify a token from an inbound Initial.
 * @param token      Raw token bytes (may be NULL/len 0 for an empty token).
 * @param len        Token length.
 * @param peer_addr  Datagram source address. Compared as opaque bytes to the
 *                   blob sealed into the token. Not inspected.
 * @param dcid       Destination Connection ID of the Initial carrying the token,
 *                   checked against the SCID this token advertised. NULL fails.
 * @param now        Caller time, the same clock seal stamped. A non-finite value
 *                   is INVALID: a NaN comparison would never expire the token.
 * @param out        Filled on VALID; ignored otherwise.
 * @return Classification, see YAWT_Q_RetryToken_Result_t.
 * @note A non-empty blob must match length and bytes (RFC 9000 §8.1.4). An
 *       empty blob is unbound. Expires after YAWT_Q_RETRY_TOKEN_TTL.
 */
YAWT_Q_RetryToken_Result_t YAWT_q_retry_token_open(const uint8_t *token, size_t len,
                                                   const YAWT_Q_PeerAddr_t *peer_addr,
                                                   const YAWT_Q_Cid_t *dcid,
                                                   double now, YAWT_Q_RetryToken_t *out);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Build a complete Retry packet (header + token + Retry Integrity Tag).
 * @param odcid    Original Destination Connection ID (client's first Initial DCID).
 * @param version  QUIC version.
 * @param dcid     Destination Connection ID = the client's Source Connection ID.
 * @param scid     Source Connection ID = the CID we are advertising (≠ odcid).
 * @param token    Sealed token bytes.
 * @param token_len Token length.
 * @param buf      Output buffer.
 * @param buf_len  Capacity.
 * @return Total packet bytes, or negative on error.
 */
int YAWT_q_retry_build(const YAWT_Q_Cid_t *odcid, uint32_t version,
                       const YAWT_Q_Cid_t *dcid, const YAWT_Q_Cid_t *scid,
                       const uint8_t *token, size_t token_len,
                       uint8_t *buf, size_t buf_len);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Verify the Retry Integrity Tag on a received Retry packet.
 * @param odcid    Our original Destination Connection ID (what we put in our first Initial).
 * @param pkt      Full Retry packet bytes, including the trailing 16-byte tag.
 * @param pkt_len  Length of pkt.
 * @return 1 if the tag validates, 0 otherwise.
 * @note RFC 9001 §5.8: a client MUST discard a Retry whose tag cannot be validated.
 */
int YAWT_q_retry_integrity_ok(const YAWT_Q_Cid_t *odcid, const uint8_t *pkt, size_t pkt_len);

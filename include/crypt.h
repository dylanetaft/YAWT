/**
 * @file crypt.h
 * @brief QUIC cryptographic operations — credential management, TLS handshake,
 *        key derivation, and packet protection (GnuTLS backend).
 */

/**
 * @defgroup Crypt 
 * @ingroup QUIC
 * @brief QUIC cryptographic operations and credential management.
 *
 * The credential API (@ref YAWT_q_crypto_cred_new, @ref YAWT_q_crypto_cred_free)
 * is part of the public interface — applications must create credentials before
 * starting the server or client. The remaining functions are used internally by
 * the QUIC connection layer but are documented here for completeness and for
 * users building custom QUIC pipelines.
 */

#pragma once
#include <stdint.h>
#include <stddef.h>
#include <gnutls/gnutls.h>
#include <stdbool.h>
#include "quic.h"
#include "security.h"



/**
 * @ingroup Crypt
 * @brief Opaque cryptographic credential handle.
 * @note Holds TLS certificate, private key, and GnuTLS session configuration.
 *       Created once at startup and shared across all connections.
 */
typedef struct YAWT_Q_Crypto_Cred_t YAWT_Q_Crypto_Cred_t;

/**
 * @ingroup Crypt
 * @brief Opaque per-connection cryptographic state.
 * @note Holds GnuTLS session, key material at each encryption level, and
 *       CRYPTO frame reassembly buffers. Created by YAWT_q_crypto_init().
 */
typedef struct YAWT_Q_Crypto_t YAWT_Q_Crypto_t;

/**
 * @ingroup Crypt
 * @brief QUIC encryption levels — index into level_keys[4] array.
 * @note These match gnutls_record_encryption_level_t values.
 *
 * Secret sources per level:
 *   - INITIAL:     Derived from client's DCID + well-known salt (RFC 9001 §5.2).
 *                  No TLS handshake needed — both sides compute independently.
 *   - EARLY:       0-RTT secrets from TLS (not implemented).
 *   - HANDSHAKE:   TLS handshake secrets, delivered by GnuTLS _on_secret callback.
 *   - APPLICATION: TLS application traffic secrets, delivered by GnuTLS _on_secret callback.
 *
 * For all levels, the same HKDF-Expand-Label step converts the traffic secret
 * into usable key/iv/hp:
 *   - key = HKDF-Expand-Label(secret, "quic key", "", key_len)
 *   - iv  = HKDF-Expand-Label(secret, "quic iv",  "", 12)
 *   - hp  = HKDF-Expand-Label(secret, "quic hp",  "", key_len)
 */
typedef enum {
  YAWT_Q_LEVEL_INITIAL = 0,
  YAWT_Q_LEVEL_EARLY = 1,
  YAWT_Q_LEVEL_HANDSHAKE = 2,
  YAWT_Q_LEVEL_APPLICATION = 3
} YAWT_Q_Encryption_Level_t;

static inline YAWT_Q_Encryption_Level_t YAWT_q_pkt_type_to_level(YAWT_Q_Packet_Type_t type) {
  switch (type) {
    case YAWT_Q_PKT_TYPE_INITIAL:   return YAWT_Q_LEVEL_INITIAL;
    case YAWT_Q_PKT_TYPE_0RTT:      return YAWT_Q_LEVEL_EARLY;
    case YAWT_Q_PKT_TYPE_HANDSHAKE: return YAWT_Q_LEVEL_HANDSHAKE;
    default:                         return YAWT_Q_LEVEL_APPLICATION;
  }
}

/**
 * @ingroup Crypt
 * @brief Per-level key state — tracks lifecycle of encryption keys at each level.
 * @note - INACTIVE: no keys, can't encrypt/decrypt or accept CRYPTO frames.
 *       - ACTIVE:   keys installed, can encrypt/decrypt, accepts CRYPTO frames.
 *       - DONE:     keys installed, can still encrypt/decrypt (retransmits), rejects new CRYPTO frames.
 */
typedef enum {
  YAWT_Q_KEY_STATE_INACTIVE = 0,
  YAWT_Q_KEY_STATE_ACTIVE,
  YAWT_Q_KEY_STATE_DONE
} YAWT_Q_Key_State_t;


/**
 * @ingroup Crypt
 * @brief Create server or client credentials from certificate and key files.
 * @param cert_file Path to the PEM-encoded certificate file.
 * @param key_file Path to the PEM-encoded private key file.
 * @param ca_file Path to the PEM-encoded CA file for client verification (NULL to skip).
 * @return Allocated credential handle, or NULL on error.
 * @note The credential handle is shared across all connections and must outlive them.
 *       Free with YAWT_q_crypto_cred_free() when no longer needed.
 */
YAWT_Q_Crypto_Cred_t *YAWT_q_crypto_cred_new(const char *cert_file,
                                              const char *key_file,
                                              const char *ca_file);

/**
 * @ingroup Crypt
 * @brief Free credentials and associated GnuTLS resources.
 * @param cred Pointer to the credential handle pointer. Sets *cred = NULL.
 * @note Idempotent against NULL (double-free safe).
 */
void YAWT_q_crypto_cred_free(YAWT_Q_Crypto_Cred_t **cred);

/**
 * @ingroup Crypt
 * @brief Validate certificate in credentials (expiry, SAN, hostname match).
 * @param cred The credential handle to validate.
 * @param hostname Optional hostname to check against certificate (NULL to skip).
 * @return YAWT_Q_OK if valid, YAWT_Q_ERR_CERT_INVALID if any check fails.
 * @note Logs detailed warnings/errors for each issue found.
 */
YAWT_Err_t YAWT_q_crypto_cert_validate(YAWT_Q_Crypto_Cred_t *cred, const char *hostname);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Initialize per-connection crypto state.
 * @param role The endpoint role (client or server).
 * @param cred The shared credential handle.
 * @param original_dcid Client's random DCID from first Initial (for transport params).
 * @param our_cid Our source connection ID (for transport params).
 * @param local_fc Local flow control limits (advertised to peer).
 * @param peer_fc Peer flow control limits (received from peer).
 * @param err Output error code on failure (can be NULL).
 * @return Allocated crypto object, or NULL on error.
 */
YAWT_Q_Crypto_t *YAWT_q_crypto_init(YAWT_Q_Con_Role_t role, YAWT_Q_Crypto_Cred_t *cred,
                    const YAWT_Q_Cid_t *original_dcid,
                    const YAWT_Q_Cid_t *our_cid,
                    YAWT_Q_FlowControl_t *local_fc,
                    YAWT_Q_FlowControl_t *peer_fc,
                    YAWT_Err_t *err);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Free GnuTLS resources and crypto state.
 * @param crypto The crypto object to free.
 */
void YAWT_q_crypto_free(YAWT_Q_Crypto_t *crypto);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Get outbound TLS data for a given encryption level.
 * @param crypto The crypto object.
 * @param level The encryption level.
 * @param out_len Pointer to receive the data length.
 * @return Pointer to the data, or NULL if no data available.
 * @note Marks the data as consumed (resets length to 0). The pointer remains valid
 *       until the next crypto_feed call or crypto_free.
 */
const uint8_t *YAWT_q_crypto_pop_tx(YAWT_Q_Crypto_t *crypto, int level, size_t *out_len);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Feed a received CRYPTO frame to the TLS engine.
 * @param crypto The crypto object.
 * @param frame The CRYPTO frame (determines encryption level from frame->pkt_type).
 * @return YAWT_Q_OK on success, or an error code.
 * @note Handles offset-based reassembly internally. After calling, check
 *       crypto->out_buf[level] for handshake data to send back.
 */
YAWT_Err_t YAWT_q_crypto_feed(YAWT_Q_Crypto_t *crypto,
                                    const YAWT_Q_Frame_t *frame);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Fill a buffer with random bytes (not cryptographically secure).
 * @param buf Output buffer.
 * @param len Number of random bytes to generate.
 * @return 0 on success, negative on error.
 */
int YAWT_q_crypto_random_nonce(void *buf, size_t len);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Start the TLS handshake (client calls this to produce ClientHello).
 * @param crypto The crypto object.
 * @return 0 on success, negative on error.
 */
int YAWT_q_crypto_start(YAWT_Q_Crypto_t *crypto);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Set the SNI hostname for client connections.
 * @param crypto The crypto object.
 * @param hostname The hostname to use for SNI and certificate verification.
 * @note Must be called before YAWT_q_crypto_start(). Enables SNI and server
 *       certificate verification for client connections.
 */
void YAWT_q_crypto_set_hostname(YAWT_Q_Crypto_t *crypto, const char *hostname);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Derive Initial encryption keys from client's Destination Connection ID (RFC 9001 §5.2).
 * @param crypto The crypto object.
 * @param dcid The client's Destination Connection ID.
 * @return 0 on success, negative on error.
 */
int YAWT_q_crypto_derive_initial_keys(YAWT_Q_Crypto_t *crypto,
                                       const YAWT_Q_Cid_t *dcid);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Remove header protection in-place (RFC 9001 §5.4).
 * @param pkt The packet whose header protection will be removed.
 * @param crypto The crypto object with keys for the packet's encryption level.
 * @return 0 on success, negative on error.
 */
int YAWT_q_crypto_unprotect_header(YAWT_Q_Packet_t *pkt, YAWT_Q_Crypto_t *crypto);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Derive the 5-byte header protection mask (RFC 9001 §5.4).
 * @param aead_cipher Negotiated AEAD cipher.
 * @param hp_key Header protection key.
 * @param hp_key_len Key length (16 for AES-128, 32 for AES-256/ChaCha20).
 * @param sample 16-byte ciphertext sample.
 * @param mask Output: 5 mask bytes.
 * @return 0 on success, negative on error.
 * @note AES-GCM/CCM use AES-ECB; ChaCha20-Poly1305 uses raw ChaCha20 with
 *       sample[0..3] as the little-endian counter and sample[4..15] as the nonce.
 */
int YAWT_q_crypto_hp_mask(gnutls_cipher_algorithm_t aead_cipher,
                          const uint8_t *hp_key, size_t hp_key_len,
                          const uint8_t sample[16], uint8_t mask[5]);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief AEAD decrypt payload in-place (RFC 9001 §5.3).
 * @param pkt The packet whose payload will be decrypted.
 * @param crypto The crypto object with keys for the packet's encryption level.
 * @return 0 on success, negative on error.
 */
int YAWT_q_crypto_decrypt_payload(YAWT_Q_Packet_t *pkt, YAWT_Q_Crypto_t *crypto);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Unprotect header + decrypt payload of a parsed packet in-place.
 * @param pkt The packet to unprotect.
 * @param crypto The crypto object.
 * @param largest_pn Largest PN received in this packet's PN space, used to reconstruct
 *                   the full packet number (RFC 9000 Appendix A) before building the nonce.
 * @return 0 on success, negative on error.
 * @note After this call, the packet's PN and payload contain true values.
 */
int YAWT_q_crypto_unprotect_packet(YAWT_Q_Packet_t *pkt, YAWT_Q_Crypto_t *crypto,
                                   uint64_t largest_pn);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Protect (encrypt + apply header protection) an outbound packet in-place.
 * @param buf Buffer containing unprotected header + plaintext payload + 16 bytes AEAD tag space.
 * @param buf_len Total buffer length.
 * @param pkt The packet metadata (determines encryption level from pkt->type).
 * @param crypto The crypto object.
 * @return 0 on success, negative on error.
 */
int YAWT_q_crypto_protect_packet(uint8_t *buf, size_t buf_len,
                                  const YAWT_Q_Packet_t *pkt,
                                  YAWT_Q_Crypto_t *crypto);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Check if the TLS handshake has completed.
 * @param crypto The crypto object.
 * @return Non-zero if handshake is complete, 0 otherwise.
 */
int YAWT_q_crypto_is_handshake_complete(const YAWT_Q_Crypto_t *crypto);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Check if keys are available at a given encryption level.
 * @param crypto The crypto object.
 * @param level The encryption level to check.
 * @return Non-zero if keys are available, 0 otherwise.
 */
int YAWT_q_crypto_key_level_available(const YAWT_Q_Crypto_t *crypto, YAWT_Q_Encryption_Level_t level);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Get the last TLS alert received, if any.
 * @param crypto The crypto object.
 * @return The TLS alert description code (0 = no alert received).
 * @note RFC 9000 §22.5: CRYPTO_ERROR = 0x0100 + tls_alert_code.
 */
uint8_t YAWT_q_crypto_get_tls_alert(const YAWT_Q_Crypto_t *crypto);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Clear the stored TLS alert.
 * @param crypto The crypto object.
 */
void YAWT_q_crypto_clear_tls_alert(YAWT_Q_Crypto_t *crypto);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Mark that this connection's attempt used a Retry, and record the Retry's
 *        Source Connection ID (the value of retry_source_connection_id, TP 0x10).
 * @param crypto The crypto object.
 * @param retry_scid The Source Connection ID from the Retry packet.
 * @note Server: called when a connection is created from a Retry token, so
 *       _tp_send emits 0x10. Client: called when a Retry is accepted, so
 *       _tp_recv requires and checks 0x10.
 */
void YAWT_q_crypto_set_retry(YAWT_Q_Crypto_t *crypto, const YAWT_Q_Cid_t *retry_scid);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Record the Source Connection ID of the peer's first Initial.
 * @param crypto The crypto object.
 * @param scid The observed Source Connection ID.
 * @note First call wins; later calls are ignored. This is the expected value of
 *       the peer's initial_source_connection_id (TP 0x0f). After a Retry the
 *       client adopts this value as its Destination Connection ID once the
 *       server's Initial unprotects (§7.2); it is not the Retry SCID. The client
 *       does not change its own Source Connection ID.
 */
void YAWT_q_crypto_note_peer_initial_scid(YAWT_Q_Crypto_t *crypto, const YAWT_Q_Cid_t *scid);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Whether a Source Connection ID differs from the recorded first Initial.
 * @param crypto The crypto object.
 * @param scid The Source Connection ID from the long header. Cleartext; the
 *             caller compares it before unprotect.
 * @return 1 if a first Initial SCID is already recorded and this one differs in
 *         length or bytes. 0 if none is recorded yet, or this one matches.
 * @note 0 means nothing is recorded yet, which is the first Initial itself.
 *       The caller discards on 1 (§7.2) and does not adopt from it. Recording
 *       happens only after that first Initial unprotects.
 */
int YAWT_q_crypto_peer_initial_scid_differs(const YAWT_Q_Crypto_t *crypto,
                                            const YAWT_Q_Cid_t *scid);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Whether a first Initial Source Connection ID has been recorded.
 * @param crypto The crypto object.
 * @return 1 if recorded, 0 otherwise.
 * @note Set only when the peer's first Initial is unprotected and processed,
 *       on both sides. On the client it doubles as the "a server Initial was
 *       received and processed" marker for the §17.2.5.2 Retry-discard rule.
 */
int YAWT_q_crypto_peer_initial_scid_seen(const YAWT_Q_Crypto_t *crypto);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Peer state needed to validate transport parameters (RFC 9000 §7.3).
 * @note Separated from YAWT_Q_Crypto_t so the decoder is a pure function over
 *       the extension bytes and can be exercised without a TLS session.
 */
typedef struct {
  YAWT_Q_Con_Role_t role;          /**< Our role; the peer has the other one. */
  YAWT_Q_Cid_t original_dcid;      /**< Client: expected 0x00 value. */
  YAWT_Q_Cid_t peer_initial_scid;  /**< Expected 0x0f value. */
  YAWT_Q_Cid_t retry_scid;         /**< Client: expected 0x10 value after Retry. */
  bool have_peer_initial_scid;     /**< Whether peer_initial_scid was observed. */
  bool used_retry;                 /**< Client: a Retry was accepted. */
} YAWT_Q_TpContext_t;

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Decode and validate the peer's QUIC transport parameters (RFC 9000 §18).
 * @param data Raw transport-parameters extension bytes.
 * @param len Length of @p data.
 * @param ctx Peer state used by the §7.3 connection-ID checks.
 * @param out Receives the peer's flow-control parameters on success.
 * @return YAWT_Q_OK on success; YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR if the
 *         extension is malformed, contains a duplicate or out-of-range value,
 *         or fails a connection-ID binding check.
 * @note Unknown parameters are ignored (§7.4.1). The output is zeroed before
 *       parsing and is only meaningful when the function returns YAWT_Q_OK.
 */
YAWT_Err_t YAWT_q_crypto_decode_transport_params(const uint8_t *data, size_t len,
                                                 const YAWT_Q_TpContext_t *ctx,
                                                 YAWT_Q_FlowControl_t *out);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Get the transport-parameter validation error recorded during the handshake.
 * @param crypto The crypto object.
 * @return A QUIC error code (e.g. TRANSPORT_PARAMETER_ERROR), or 0 if valid.
 * @note Set by the TP receiver when a parameter is invalid or a Retry-bound
 *       connection ID does not match.
 */
int YAWT_q_crypto_tp_error(const YAWT_Q_Crypto_t *crypto);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Seal a Retry token: type byte || 12-byte nonce || AES-128-GCM(...) || tag.
 * @param tok Plaintext. odcid and scid are read; issued is stamped from @p now.
 * @param addr Peer blob to bind, not inspected. NULL or a zero @p addr_len leaves
 *             the token unbound. Longer than 255 bytes is rejected.
 * @param addr_len Length of @p addr.
 * @param now Caller time, the same value later passed to open. Not unix time, and
 *            not read from a clock here. A non-finite value is rejected.
 * @param out Output buffer.
 * @param out_len In: capacity; out: bytes written.
 * @return 0 on success, negative on error.
 * @note The type byte 0x01 sits outside the AEAD so a Retry token is distinguishable
 *       from a future NEW_TOKEN without the key (RFC 9000 §8.1.1). The key is
 *       process-wide and drawn on first use. It is not per-connection: Retry exists
 *       to forget the connection.
 */
int YAWT_q_crypto_retry_token_seal(const YAWT_Q_RetryToken_t *tok,
                                   const void *addr, size_t addr_len,
                                   double now, uint8_t *out, size_t *out_len);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Open and classify a token from an inbound Initial.
 * @param token Raw token bytes. NULL or a zero @p len is empty.
 * @param len Token length.
 * @param addr Peer blob to compare with the blob sealed into the token. Not inspected.
 * @param addr_len Length of @p addr. A zero length is unbound.
 * @param dcid Destination Connection ID of the Initial carrying the token, checked
 *             against the SCID this token advertised. NULL fails closed.
 * @param now Caller time, the same clock seal stamped. A non-finite value is INVALID.
 * @param out Filled on VALID. Ignored otherwise. May be NULL.
 * @return Classification, see YAWT_Q_RetryToken_Result_t.
 * @note A non-empty sealed blob must match length and bytes (RFC 9000 §8.1.4).
 *       An empty blob is unbound.
 */
YAWT_Q_RetryToken_Result_t YAWT_q_crypto_retry_token_open(const uint8_t *token, size_t len,
                                                          const void *addr, size_t addr_len,
                                                          const YAWT_Q_Cid_t *dcid,
                                                          double now, YAWT_Q_RetryToken_t *out);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Compute the Retry Integrity Tag over an encoded Retry body.
 * @param body Encoded Retry packet without the trailing 16-byte tag.
 * @param body_len Length of @p body.
 * @param odcid Original Destination Connection ID. Covered by the tag, not present
 *              in the Retry header (RFC 9001 §5.8).
 * @param tag Output. 16 bytes.
 * @return 0 on success, negative on error.
 * @note Uses the fixed v1 key and nonce, not the process token key. Called by
 *       packet encode after the header and token are written.
 */
int YAWT_q_crypto_retry_integrity_tag(const uint8_t *body, size_t body_len,
                                      const YAWT_Q_Cid_t *odcid, uint8_t tag[16]);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Verify the Retry Integrity Tag on a received Retry packet.
 * @param odcid Our original Destination Connection ID.
 * @param pkt Full Retry packet bytes, including the trailing 16-byte tag.
 * @param pkt_len Length of @p pkt.
 * @return 1 if the tag validates, 0 otherwise.
 * @note RFC 9001 §5.8: a client MUST discard a Retry whose tag cannot be validated.
 */
int YAWT_q_crypto_retry_integrity_ok(const YAWT_Q_Cid_t *odcid, const uint8_t *pkt,
                                     size_t pkt_len);

#include "crypt.h"
#include "quic.h"
#include "security.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <math.h>
#include <endian.h>
#include <stdbool.h>
#include <gnutls/crypto.h>
#include <gnutls/x509.h>
#include "logger.h"


// Per-level keys derived by GnuTLS
typedef struct YAWT_Q_Level_Keys_t {
  uint8_t secret_read[48];   // traffic secret for reading (max SHA-384 = 48 bytes)
  uint8_t secret_write[48];  // traffic secret for writing
  size_t secret_len;

  // Derived from traffic secret via HKDF-Expand-Label("quic key"/"quic iv"/"quic hp").
  // HKDF-Expand-Label builds TLS 1.3 info: { uint16 length, "tls13 " + label, "" }
  uint8_t key_read[32];   // AEAD key for decryption (16 bytes for AES-128-GCM)
  uint8_t iv_read[12];    // AEAD IV — XOR'd with packet number to form nonce
  uint8_t hp_read[32];    // Header protection key (AES-ECB or ChaCha20, per AEAD)
  uint8_t key_write[32];  // AEAD key for encryption
  uint8_t iv_write[12];
  uint8_t hp_write[32];
  size_t key_len;         // 16 for AES-128-GCM, 32 for AES-256-GCM
  int aead_cipher;        // gnutls_cipher_algorithm_t for AEAD encrypt/decrypt

  YAWT_Q_Key_State_t state;   // lifecycle state for this level's keys
} YAWT_Q_Level_Keys_t;

typedef struct YAWT_Q_Crypto_t {
  gnutls_session_t session;
  YAWT_Q_Con_Role_t role;

  // Keys per encryption level (Initial=0, Early=1, Handshake=2, Application=3)
  YAWT_Q_Level_Keys_t level_keys[4];

  // Outbound handshake data buffered per level (to be wrapped in CRYPTO frames)
  uint8_t *out_buf[4];
  size_t out_len[4];

  // Inbound CRYPTO reassembly — handles out-of-order CRYPTO frames
  ANB_Slab_t *rx_crypto_buf;              // header, then len payload bytes
  uint64_t rx_crypto_next_offset[4];      // next expected contiguous byte offset per level

  int handshake_complete;

  // CIDs for transport parameters (RFC 9000 §18.2)
  YAWT_Q_Cid_t original_dcid;   // client's random DCID from first Initial
  YAWT_Q_Cid_t our_cid;         // our source connection ID

  /* Retry transport-parameter binding (RFC 9000 §7.3, §18.2). Separate from the
   * connection CIDs because _tp_send/_tp_recv can only see this struct:
   *   - used_retry: server side, emit retry_source_connection_id (0x10); client
   *     side, require it and drop a second Retry. Cannot be inferred from
   *     retry_scid.len — a zero-length Retry CID is legal from a peer.
   *   - retry_scid: the value of 0x10. Server: a copy of our_cid. Client: the
   *     Source Connection ID of the Retry we accepted.
   *   - peer_initial_scid: Source Connection ID of the peer's first Initial, the
   *     expected value of their initial_source_connection_id (0x0f). On the client
   *     this is also the Destination Connection ID adopted from that Initial, which
   *     may differ from retry_scid (§7.2, §17.2.5.3). retry_scid stays the Retry
   *     SCID for 0x10; the client does not change its own Source Connection ID.
   *     have_peer_initial_scid distinguishes "unset" from a legal zero-length SCID. */
  bool used_retry;
  YAWT_Q_Cid_t retry_scid;
  bool have_peer_initial_scid;
  YAWT_Q_Cid_t peer_initial_scid;
  /* Set by _tp_recv when a Retry-bound transport parameter (§7.3) is missing or
   * wrong: a QUIC connection error code (0 = none). Checked by the CRYPTO frame
   * handler after feeding, so the failure surfaces as a CONNECTION_CLOSE from
   * the connection layer rather than a bare TLS abort. */
  int tp_error;

  YAWT_Q_FlowControl_t *peer_fc;  // points to connection's peer_fc
  YAWT_Q_FlowControl_t *local_fc; // points to connection's local_fc

  uint8_t last_tls_alert;         // last TLS alert received (0 = none)
  char hostname[256];             // SNI hostname for client connections
} YAWT_Q_Crypto_t;
typedef struct YAWT_Q_Crypto_Cred_t {
  gnutls_certificate_credentials_t cred;
} YAWT_Q_Crypto_Cred_t;


// RFC 9001 §5.2 — QUIC v1 initial salt
static const uint8_t INITIAL_SALT[] = {
  0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
  0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
};

// Build TLS 1.3 HkdfLabel info and call gnutls_hkdf_expand.
// label is WITHOUT the "tls13 " prefix (e.g. "quic key").
static int _hkdf_expand_label(gnutls_mac_algorithm_t hash,
                               const uint8_t *secret, size_t secret_len,
                               const char *label, size_t label_len,
                               uint8_t *out, size_t out_len) {
  // HkdfLabel = { uint16 length, opaque label<7..255>, opaque context<0..255> }
  // label wire format: "tls13 " + label
  size_t tls_label_len = 6 + label_len; // "tls13 " prefix
  size_t info_len = 2 + 1 + tls_label_len + 1; // length(2) + label_len_byte(1) + label + context_len_byte(1)
  uint8_t info[256];

  if (info_len > sizeof(info)) return -1;

  size_t pos = 0;
  // uint16 length
  info[pos++] = (uint8_t)(out_len >> 8);
  info[pos++] = (uint8_t)(out_len & 0xff);
  // opaque label<7..255>: length byte + "tls13 " + label
  info[pos++] = (uint8_t)tls_label_len;
  memcpy(info + pos, "tls13 ", 6);
  pos += 6;
  memcpy(info + pos, label, label_len);
  pos += label_len;
  // opaque context<0..255>: empty
  info[pos++] = 0;

  gnutls_datum_t secret_d = { .data = (void *)secret, .size = secret_len };
  gnutls_datum_t info_d = { .data = info, .size = pos };

  return gnutls_hkdf_expand(hash, &secret_d, &info_d, out, out_len);
}

// Derive key/iv/hp from a traffic secret. key_len is the AEAD key size (e.g. 16).
// is_read: 1 = derive read keys, 0 = derive write keys
static int _derive_pkt_keys(YAWT_Q_Level_Keys_t *keys,
                             gnutls_mac_algorithm_t hash, int is_read) {

  const uint8_t *secret = is_read ? keys->secret_read : keys->secret_write;
  uint8_t *key = is_read ? keys->key_read : keys->key_write;
  uint8_t *iv  = is_read ? keys->iv_read  : keys->iv_write;
  uint8_t *hp  = is_read ? keys->hp_read  : keys->hp_write;
  int ret;
  // Key expansion labels (RFC 9001 §5.1)
  ret = _hkdf_expand_label(hash, secret, keys->secret_len, "quic key", 8, key, keys->key_len);
  if (ret < 0) return ret;
  // IV is always 12 bytes for QUIC (RFC 9001 §5.3)
  ret = _hkdf_expand_label(hash, secret, keys->secret_len, "quic iv", 7, iv, 12);
  if (ret < 0) return ret;
  ret = _hkdf_expand_label(hash, secret, keys->secret_len, "quic hp", 7, hp, keys->key_len);
  if (ret < 0) return ret;

  return 0;
}

static void _build_nonce(const uint8_t iv[12], uint64_t packet_num, uint8_t nonce[12]) {
  memcpy(nonce, iv, 12);
  nonce[11] ^= (uint8_t)(packet_num);
  nonce[10] ^= (uint8_t)(packet_num >> 8);
  nonce[9]  ^= (uint8_t)(packet_num >> 16);
  nonce[8]  ^= (uint8_t)(packet_num >> 24);
  nonce[7]  ^= (uint8_t)(packet_num >> 32);
  nonce[6]  ^= (uint8_t)(packet_num >> 40);
  nonce[5]  ^= (uint8_t)(packet_num >> 48);
  nonce[4]  ^= (uint8_t)(packet_num >> 56);
}

static int _on_handshake_read(gnutls_session_t session,
                               gnutls_record_encryption_level_t level,
                               gnutls_handshake_description_t htype,
                               const void *data, size_t data_size) {
  YAWT_Q_Crypto_t *crypto = gnutls_session_get_ptr(session);
  YAWT_LOG(YAWT_LOG_DEBUG, "handshake_read: level=%d, htype=%d, size=%zu", level, htype, data_size);

  // QUIC must not send ChangeCipherSpec (RFC 9001 §8.4)
  if (htype == GNUTLS_HANDSHAKE_CHANGE_CIPHER_SPEC) return 0;

  uint8_t *new_buf = realloc(crypto->out_buf[level],
                              crypto->out_len[level] + data_size);
  if (!new_buf) return -1;

  memcpy(new_buf + crypto->out_len[level], data, data_size);
  crypto->out_buf[level] = new_buf;
  crypto->out_len[level] += data_size;
  return 0;
}

static int _on_secret(gnutls_session_t session,
                       gnutls_record_encryption_level_t level,
                       const void *secret_read, const void *secret_write,
                       size_t secret_size) {
  YAWT_Q_Crypto_t *crypto = gnutls_session_get_ptr(session);
  YAWT_Q_Level_Keys_t *keys = &crypto->level_keys[level];

  gnutls_cipher_algorithm_t neg_cipher = gnutls_cipher_get(session);
  gnutls_mac_algorithm_t neg_mac = gnutls_mac_get(session);
  YAWT_LOG(YAWT_LOG_DEBUG, "_on_secret: level=%d, secret_read=%p, secret_write=%p, size=%zu, "
           "cipher=%d (%s), mac=%d (%s), key_size=%zu",
           level, secret_read, secret_write, secret_size,
           neg_cipher, gnutls_cipher_get_name(neg_cipher),
           neg_mac, gnutls_mac_get_name(neg_mac),
           gnutls_cipher_get_key_size(neg_cipher));

  if (secret_read) memcpy(keys->secret_read, secret_read, secret_size);
  if (secret_write) memcpy(keys->secret_write, secret_write, secret_size);
  keys->secret_len = secret_size;

  // Derive packet protection keys from negotiated cipher suite
  // gnutls_mac_get() returns GNUTLS_MAC_AEAD for TLS 1.3 — use PRF hash instead
  gnutls_mac_algorithm_t hash = (gnutls_mac_algorithm_t)gnutls_prf_hash_get(session);
  keys->key_len = gnutls_cipher_get_key_size(gnutls_cipher_get(session));
  keys->aead_cipher = gnutls_cipher_get(session);

  if (secret_read) _derive_pkt_keys(keys, hash, 1);
  if (secret_write) _derive_pkt_keys(keys, hash, 0);
  keys->state = YAWT_Q_KEY_STATE_ACTIVE;

  // When a new level activates, the previous level is done.
  // Handshake→DONE only once Application *read* secret is installed: on the server,
  // gnutls first delivers Application secret_write (after sending its own Finished)
  // while the client's Finished is still in flight at Handshake level. Dropping
  // Handshake-rx then would reject the client's Finished. The read secret is only
  // derived once the client's Finished has been consumed (RFC 9001 §4.9.2 — server
  // may drop Handshake keys after handshake confirmation).
  if (level == GNUTLS_ENCRYPTION_LEVEL_HANDSHAKE) {
    crypto->level_keys[YAWT_Q_LEVEL_INITIAL].state = YAWT_Q_KEY_STATE_DONE;
  } else if (level == GNUTLS_ENCRYPTION_LEVEL_APPLICATION && secret_read) {
    crypto->level_keys[YAWT_Q_LEVEL_HANDSHAKE].state = YAWT_Q_KEY_STATE_DONE;
  }
  return 0;
}

static int _on_alert(gnutls_session_t session,
                      gnutls_record_encryption_level_t level,
                      gnutls_alert_level_t alert_level,
                      gnutls_alert_description_t alert_desc) {
  YAWT_Q_Crypto_t *crypto = gnutls_session_get_ptr(session);
  (void)level;
  (void)alert_level;
  if (crypto && alert_desc != 0) {
    crypto->last_tls_alert = (uint8_t)alert_desc;
    YAWT_LOG(YAWT_LOG_WARN, "TLS alert received: %d (%s)", alert_desc, gnutls_alert_get_name(alert_desc));
  }
  return 0;
}

static void _cert_sanity_check(gnutls_certificate_credentials_t cred) {
  gnutls_x509_crt_t *crt_list = NULL;
  unsigned int n = 0;
  int ret = gnutls_certificate_get_x509_crt(cred, 0, &crt_list, &n);
  if (ret < 0 || n == 0) {
    YAWT_LOG(YAWT_LOG_WARN, "could not extract certificate for validation");
    return;
  }

  gnutls_x509_crt_t crt = crt_list[0];

  unsigned int pk_bits = 0;
  int pk_algo = gnutls_x509_crt_get_pk_algorithm(crt, &pk_bits);
  const char *pk_name = gnutls_pk_algorithm_get_name(pk_algo);
  YAWT_LOG(YAWT_LOG_INFO, "certificate: %s %u-bit key", pk_name ? pk_name : "unknown", pk_bits);

  time_t now = time(NULL);
  time_t activation = gnutls_x509_crt_get_activation_time(crt);
  time_t expiration = gnutls_x509_crt_get_expiration_time(crt);

  if (now < activation) {
    YAWT_LOG(YAWT_LOG_ERROR, "certificate not yet valid (activates %ld)", (long)activation);
  }
  if (now > expiration) {
    YAWT_LOG(YAWT_LOG_ERROR, "certificate expired (expired %ld)", (long)expiration);
  }

  int has_san = 0;
  for (unsigned int i = 0; ; i++) {
    char san_buf[256];
    size_t san_len = sizeof(san_buf);
    unsigned int san_type;
    ret = gnutls_x509_crt_get_subject_alt_name2(crt, i, san_buf, &san_len, &san_type, NULL);
    if (ret < 0) break;
    has_san = 1;
    if (san_type == GNUTLS_SAN_DNSNAME) {
      YAWT_LOG(YAWT_LOG_INFO, "certificate SAN: DNS:%s", san_buf);
    } else if (san_type == GNUTLS_SAN_IPADDRESS) {
      YAWT_LOG(YAWT_LOG_INFO, "certificate SAN: IP:%s", san_buf);
    }
  }

  if (!has_san) {
    YAWT_LOG(YAWT_LOG_WARN, "certificate has no Subject Alternative Name (SAN) - clients may reject");
  }

  gnutls_x509_crt_deinit(crt);
  free(crt_list);
}

YAWT_Q_Crypto_Cred_t *YAWT_q_crypto_cred_new(const char *cert_file,
                                               const char *key_file,
                                               const char *ca_file) {
  YAWT_Q_Crypto_Cred_t *cred = malloc(sizeof(YAWT_Q_Crypto_Cred_t));
  if (!cred) return NULL;

  int ret = gnutls_certificate_allocate_credentials(&cred->cred);
  if (ret < 0) {
    free(cred);
    return NULL;
  }

  if (cert_file && key_file) {
    ret = gnutls_certificate_set_x509_key_file(cred->cred,
                                                cert_file, key_file,
                                                GNUTLS_X509_FMT_PEM);
    if (ret < 0) goto fail;
    _cert_sanity_check(cred->cred);
  }

  if (ca_file) {
    ret = gnutls_certificate_set_x509_trust_file(cred->cred,
                                                  ca_file,
                                                  GNUTLS_X509_FMT_PEM);
    if (ret < 0) goto fail;
  } else {
    ret = gnutls_certificate_set_x509_system_trust(cred->cred);
    if (ret < 0) goto fail;
  }

  return cred;

fail:
  gnutls_certificate_free_credentials(cred->cred);
  free(cred);
  return NULL;
}

void YAWT_q_crypto_cred_free(YAWT_Q_Crypto_Cred_t **cred) {
  if (cred == NULL || *cred == NULL) return;
  gnutls_certificate_free_credentials((*cred)->cred);
  free(*cred);
  *cred = NULL;
}

YAWT_Err_t YAWT_q_crypto_cert_validate(YAWT_Q_Crypto_Cred_t *cred, const char *hostname) {
  if (!cred || !cred->cred) return YAWT_Q_ERR_INVALID_PARAM;

  gnutls_x509_crt_t *crt_list = NULL;
  unsigned int n = 0;
  int ret = gnutls_certificate_get_x509_crt(cred->cred, 0, &crt_list, &n);
  if (ret < 0 || n == 0) {
    YAWT_LOG(YAWT_LOG_ERROR, "could not extract certificate for validation");
    return YAWT_Q_ERR_CERT_INVALID;
  }

  gnutls_x509_crt_t crt = crt_list[0];
  YAWT_Err_t result = YAWT_Q_OK;

  time_t now = time(NULL);
  time_t activation = gnutls_x509_crt_get_activation_time(crt);
  time_t expiration = gnutls_x509_crt_get_expiration_time(crt);

  if (now < activation) {
    YAWT_LOG(YAWT_LOG_ERROR, "certificate not yet valid");
    result = YAWT_Q_ERR_CERT_INVALID;
  }
  if (now > expiration) {
    YAWT_LOG(YAWT_LOG_ERROR, "certificate expired");
    result = YAWT_Q_ERR_CERT_INVALID;
  }

  int has_san = 0;
  for (unsigned int i = 0; ; i++) {
    char san_buf[256];
    size_t san_len = sizeof(san_buf);
    unsigned int san_type;
    ret = gnutls_x509_crt_get_subject_alt_name2(crt, i, san_buf, &san_len, &san_type, NULL);
    if (ret < 0) break;
    has_san = 1;
  }

  if (!has_san) {
    YAWT_LOG(YAWT_LOG_ERROR, "certificate has no Subject Alternative Name (SAN)");
    result = YAWT_Q_ERR_CERT_INVALID;
  }

  if (hostname && hostname[0]) {
    if (!gnutls_x509_crt_check_hostname(crt, hostname)) {
      YAWT_LOG(YAWT_LOG_ERROR, "certificate does not match hostname '%s'", hostname);
      result = YAWT_Q_ERR_CERT_INVALID;
    } else {
      YAWT_LOG(YAWT_LOG_INFO, "certificate matches hostname '%s'", hostname);
    }
  }

  gnutls_x509_crt_deinit(crt);
  free(crt_list);
  return result;
}

// QUIC transport parameters extension (RFC 9000 §18, extension type 0x0039)
#define QUIC_TP_EXT_TYPE 0x0039

// Transport parameter identifiers (RFC 9000 §18.2), plus the reliable-reset
// extension draft that YAWT advertises but does not otherwise use.
#define TP_ORIGINAL_DCID               0x00
#define TP_MAX_IDLE_TIMEOUT            0x01
#define TP_STATELESS_RESET_TOKEN       0x02
#define TP_MAX_UDP_PAYLOAD_SIZE        0x03
#define TP_INITIAL_MAX_DATA            0x04
#define TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL  0x05
#define TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE 0x06
#define TP_INITIAL_MAX_STREAM_DATA_UNI         0x07
#define TP_INITIAL_MAX_STREAMS_BIDI    0x08
#define TP_INITIAL_MAX_STREAMS_UNI     0x09
#define TP_ACK_DELAY_EXPONENT          0x0a
#define TP_MAX_ACK_DELAY               0x0b
#define TP_DISABLE_ACTIVE_MIGRATION    0x0c
#define TP_PREFERRED_ADDRESS           0x0d
#define TP_ACTIVE_CONNECTION_ID_LIMIT  0x0e
#define TP_INITIAL_SCID                0x0f
#define TP_RETRY_SCID                  0x10
#define TP_MAX_DATAGRAM_FRAME_SIZE     0x20
#define TP_RESET_STREAM_AT             0x17f7586d2cb571ULL

// RFC 9000 §18.2: an integer transport parameter's value is exactly one
// variable-length integer. A trailing byte, or a varint that runs past the
// declared value length, makes the parameter invalid.
static bool _tp_varint_value(YAWT_Q_ReadCursor_t *rc, size_t value_end,
                             uint64_t *value) {
  if (rc->cursor >= value_end) return false;
  YAWT_q_varint_decode(rc, value);
  return rc->err == YAWT_Q_OK && rc->cursor == value_end;
}

// RFC 9000 §18.2: connection IDs are at most 20 bytes (§5.1).
static bool _tp_copy_cid(YAWT_Q_Cid_t *dst, bool *got,
                         const uint8_t *src, uint64_t len) {
  if (len > YAWT_Q_CID_LEN || (len > 0 && !src)) return false;
  dst->len = (uint8_t)len;
  if (len > 0) memcpy(dst->id, src, (size_t)len);
  *got = true;
  return true;
}

YAWT_Err_t YAWT_q_crypto_decode_transport_params(const uint8_t *data, size_t len,
                                                 const YAWT_Q_TpContext_t *ctx,
                                                 YAWT_Q_FlowControl_t *out) {
  if (!ctx || !out) return YAWT_Q_ERR_INVALID_PARAM;
  if (!data && len > 0) return YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR;
  memset(out, 0, sizeof(*out));

  YAWT_Q_ReadCursor_t rc;
  memset(&rc, 0, sizeof(rc));
  rc.data = (uint8_t *)data;
  rc.len = len;

  // Every assigned parameter is <= 0x20; reset_stream_at is the only recognized
  // high ID. Unknown parameters are ignored (§7.4.1), so they need no seen bit.
  bool seen_low[0x21] = {0};
  bool seen_reset_at = false;
  bool got_odcid = false, got_iscid = false, got_rscid = false;
  YAWT_Q_Cid_t v_odcid = {{0}, 0}, v_iscid = {{0}, 0}, v_rscid = {{0}, 0};

  while (rc.cursor < rc.len) {
    uint64_t param_id, param_len;
    YAWT_q_varint_decode(&rc, &param_id);
    YAWT_q_varint_decode(&rc, &param_len);
    if (rc.err != YAWT_Q_OK) {
      YAWT_LOG(YAWT_LOG_ERROR, "transport parameters: truncated parameter header");
      return YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR;
    }
    if (param_len > rc.len - rc.cursor) {
      YAWT_LOG(YAWT_LOG_ERROR, "transport parameters: parameter 0x%lx length %lu exceeds extension",
               param_id, param_len);
      return YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR;
    }

    size_t param_start = rc.cursor;
    size_t param_end = param_start + (size_t)param_len;

    // RFC 9000 §7.4: a parameter MUST NOT appear more than once; a receiver
    // SHOULD treat duplicates as TRANSPORT_PARAMETER_ERROR.
    if (param_id <= 0x20) {
      if (seen_low[param_id]) {
        YAWT_LOG(YAWT_LOG_ERROR, "transport parameters: duplicate parameter 0x%lx", param_id);
        return YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR;
      }
      seen_low[param_id] = true;
    } else if (param_id == TP_RESET_STREAM_AT) {
      if (seen_reset_at) {
        YAWT_LOG(YAWT_LOG_ERROR, "transport parameters: duplicate reset_stream_at");
        return YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR;
      }
      seen_reset_at = true;
    }

    uint64_t value;
    switch (param_id) {
      case TP_MAX_IDLE_TIMEOUT:
        if (!_tp_varint_value(&rc, param_end, &value)) goto invalid;
        out->max_idle_timeout = value;
        break;

      case TP_MAX_UDP_PAYLOAD_SIZE:
        // RFC 9000 §18.2: values below 1200 are invalid. Above 65527 is not
        // rejected; the send path caps the peer side at YAWT_Q_MAX_UDP_PAYLOAD.
        // Absent stays 0, which means that default.
        if (!_tp_varint_value(&rc, param_end, &value) || value < 1200) goto invalid;
        out->max_udp_payload_size = value;
        break;

      case TP_INITIAL_MAX_DATA:
        if (!_tp_varint_value(&rc, param_end, &value)) goto invalid;
        out->max_data = value;
        break;

      case TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL:
        if (!_tp_varint_value(&rc, param_end, &value)) goto invalid;
        out->max_stream_data_bidi_local = value;
        break;

      case TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE:
        if (!_tp_varint_value(&rc, param_end, &value)) goto invalid;
        out->max_stream_data_bidi_remote = value;
        break;

      case TP_INITIAL_MAX_STREAM_DATA_UNI:
        if (!_tp_varint_value(&rc, param_end, &value)) goto invalid;
        out->max_stream_data_uni = value;
        break;

      case TP_INITIAL_MAX_STREAMS_BIDI:
        // RFC 9000 §4.6: a value above 2^60 cannot name a valid stream ID.
        if (!_tp_varint_value(&rc, param_end, &value) || value > (1ULL << 60)) goto invalid;
        out->max_streams_bidi = value;
        break;

      case TP_INITIAL_MAX_STREAMS_UNI:
        if (!_tp_varint_value(&rc, param_end, &value) || value > (1ULL << 60)) goto invalid;
        out->max_streams_uni = value;
        break;

      case TP_ACK_DELAY_EXPONENT:
        // RFC 9000 §18.2: values above 20 are invalid.
        if (!_tp_varint_value(&rc, param_end, &value) || value > 20) goto invalid;
        break;

      case TP_MAX_ACK_DELAY:
        // RFC 9000 §18.2: values of 2^14 or greater are invalid.
        if (!_tp_varint_value(&rc, param_end, &value) || value >= (1ULL << 14)) goto invalid;
        break;

      case TP_DISABLE_ACTIVE_MIGRATION:
        if (param_len != 0) goto invalid;
        out->disable_active_migration = true;
        break;

      case TP_ACTIVE_CONNECTION_ID_LIMIT:
        // RFC 9000 §18.2: the value MUST be at least 2.
        if (!_tp_varint_value(&rc, param_end, &value) || value < 2) goto invalid;
        break;

      case TP_MAX_DATAGRAM_FRAME_SIZE:
        if (!_tp_varint_value(&rc, param_end, &value)) goto invalid;
        out->max_datagram_frame_size = value;
        break;

      // RFC 9000 §18.2: server-only parameters. A server receiving any of these
      // from a client closes with TRANSPORT_PARAMETER_ERROR.
      case TP_ORIGINAL_DCID:
        if (ctx->role == YAWT_Q_ROLE_SERVER ||
            !_tp_copy_cid(&v_odcid, &got_odcid, data + param_start, param_len))
          goto invalid;
        break;

      case TP_STATELESS_RESET_TOKEN:
        if (ctx->role == YAWT_Q_ROLE_SERVER || param_len != 16) goto invalid;
        break;

      case TP_PREFERRED_ADDRESS: {
        if (ctx->role == YAWT_Q_ROLE_SERVER) goto invalid;
        // RFC 9000 §18.2: a server with a zero-length handshake CID MUST NOT
        // send a preferred address, and the preferred address CID itself MUST
        // NOT be zero length.
        if (ctx->peer_initial_scid.len == 0) goto invalid;
        // 4+2+16+2 address bytes, then CID length, CID, and a 16-byte token.
        if (param_len < 41) goto invalid;
        uint8_t cid_len = data[param_start + 24];
        if (cid_len == 0 || cid_len > YAWT_Q_CID_LEN ||
            param_len != (uint64_t)(41 + cid_len))
          goto invalid;
        break;
      }

      case TP_INITIAL_SCID:
        if (!_tp_copy_cid(&v_iscid, &got_iscid, data + param_start, param_len))
          goto invalid;
        break;

      case TP_RETRY_SCID:
        if (ctx->role == YAWT_Q_ROLE_SERVER ||
            !_tp_copy_cid(&v_rscid, &got_rscid, data + param_start, param_len))
          goto invalid;
        break;

      case TP_RESET_STREAM_AT:
        // draft-ietf-quic-reliable-stream-reset §3: empty parameter.
        if (param_len != 0) goto invalid;
        break;

      default:
        break;  // RFC 9000 §7.4.1: ignore unknown parameters.
    }
    rc.cursor = param_end;
    continue;

invalid:
    YAWT_LOG(YAWT_LOG_ERROR,
             "transport parameters: invalid value for parameter 0x%lx (len %lu)",
             param_id, param_len);
    return YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR;
  }

  /* Only a client validates the server's CIDs (§7.3): the server already proved
   * the address by accepting the Retry token, and a client sends neither 0x00 nor
   * 0x10, so the server's only check here is 0x0f against the SCID it observed. */
  if (ctx->role == YAWT_Q_ROLE_CLIENT) {
    if (!got_odcid || v_odcid.len != ctx->original_dcid.len ||
        memcmp(v_odcid.id, ctx->original_dcid.id, v_odcid.len) != 0) {
      YAWT_LOG(YAWT_LOG_ERROR, "transport parameters: original_destination_connection_id mismatch");
      return YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR;
    }
    // 0x10 is present iff a Retry was received — a Retry we never got, or a
    // Retry we did get that the server failed to echo.
    if (got_rscid != ctx->used_retry ||
        (ctx->used_retry &&
         (v_rscid.len != ctx->retry_scid.len ||
          memcmp(v_rscid.id, ctx->retry_scid.id, v_rscid.len) != 0))) {
      YAWT_LOG(YAWT_LOG_ERROR, "transport parameters: retry_source_connection_id mismatch");
      return YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR;
    }
  }
  /* §7.3: both endpoints MUST send initial_source_connection_id, including a
   * zero-length value. Absence is not a zero-length CID. have_peer_initial_scid
   * is our observation of their first Initial; without it the comparison cannot
   * be made, so fail closed. */
  if (!got_iscid || !ctx->have_peer_initial_scid ||
      v_iscid.len != ctx->peer_initial_scid.len ||
      memcmp(v_iscid.id, ctx->peer_initial_scid.id, v_iscid.len) != 0) {
    YAWT_LOG(YAWT_LOG_ERROR, "transport parameters: initial_source_connection_id mismatch");
    return YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR;
  }

  return YAWT_Q_OK;
}

// GnuTLS transport-parameters callback. Validation errors are recorded in
// crypto->tp_error rather than returned so the connection layer turns them into
// a CONNECTION_CLOSE(TRANSPORT_PARAMETER_ERROR) instead of a bare TLS abort.
static int _tp_recv(gnutls_session_t session, const unsigned char *data, size_t len) {
  YAWT_Q_Crypto_t *crypto = gnutls_session_get_ptr(session);
  YAWT_Q_TpContext_t ctx = {
    .role = crypto->role,
    .original_dcid = crypto->original_dcid,
    .peer_initial_scid = crypto->peer_initial_scid,
    .retry_scid = crypto->retry_scid,
    .have_peer_initial_scid = crypto->have_peer_initial_scid,
    .used_retry = crypto->used_retry,
  };
  YAWT_Q_FlowControl_t peer_fc;

  YAWT_Err_t err = YAWT_q_crypto_decode_transport_params(data, len, &ctx, &peer_fc);
  if (err != YAWT_Q_OK) {
    crypto->tp_error = (int)err;
    YAWT_LOG(YAWT_LOG_ERROR, "invalid peer transport parameters: %s", YAWT_err_str(err));
    return 0;
  }
  *crypto->peer_fc = peer_fc;

  YAWT_LOG(YAWT_LOG_INFO, "Peer transport params: idle_timeout=%lums, max_data=%lu, bidi_local=%lu, "
           "bidi_remote=%lu, uni=%lu, streams_bidi=%lu, streams_uni=%lu, max_dgram=%lu, max_udp=%lu",
           crypto->peer_fc->max_idle_timeout,
           crypto->peer_fc->max_data, crypto->peer_fc->max_stream_data_bidi_local,
           crypto->peer_fc->max_stream_data_bidi_remote, crypto->peer_fc->max_stream_data_uni,
           crypto->peer_fc->max_streams_bidi, crypto->peer_fc->max_streams_uni,
           crypto->peer_fc->max_datagram_frame_size, crypto->peer_fc->max_udp_payload_size);
  return 0;
}

// Append a single transport parameter: varint ID + varint length + raw value
static int _tp_append(gnutls_buffer_t extdata, uint64_t id,
                       const uint8_t *val, size_t val_len) {
  int ret;
  uint8_t buf[8];
  uint64_t vlen;
  
  // Encode ID as varint
  YAWT_Err_t err = YAWT_q_varint_encode(id, buf, sizeof(buf), &vlen);
  if (err != YAWT_Q_OK) return -1;
  ret = gnutls_buffer_append_data(extdata, buf, vlen);
  if (ret < 0) return ret;
  
  // Encode length as varint
  err = YAWT_q_varint_encode(val_len, buf, sizeof(buf), &vlen);
  if (err != YAWT_Q_OK) return -1;
  ret = gnutls_buffer_append_data(extdata, buf, vlen);
  if (ret < 0) return ret;
  
  // Append value
  if (val_len > 0) {
    ret = gnutls_buffer_append_data(extdata, val, val_len);
    if (ret < 0) return ret;
  }
  return 0;
}

// Send our transport parameters (RFC 9000 §18)
static int _tp_send(gnutls_session_t session, gnutls_buffer_t extdata) {
  YAWT_Q_Crypto_t *crypto = gnutls_session_get_ptr(session);
  int ret;

  YAWT_LOG(YAWT_LOG_INFO, "_tp_send called for %s", 
           crypto->role == YAWT_Q_ROLE_SERVER ? "server" : "client");

  // RFC 9000 §18.2: server MUST include original_destination_connection_id (0x00)
  if (crypto->role == YAWT_Q_ROLE_SERVER) {
    ret = _tp_append(extdata, 0x00, crypto->original_dcid.id, crypto->original_dcid.len);
    if (ret < 0) return ret;
  }

  // RFC 9000 §18.2: both endpoints MUST include initial_source_connection_id (0x0f)
  ret = _tp_append(extdata, 0x0f, crypto->our_cid.id, crypto->our_cid.len);
  if (ret < 0) return ret;

  // RFC 9000 §7.3/§18.2: a server that issued a Retry MUST echo the Retry's
  // Source Connection ID in retry_source_connection_id (0x10). The client uses
  // it to confirm the CID it adopted actually came from that Retry.
  if (crypto->role == YAWT_Q_ROLE_SERVER && crypto->used_retry) {
    ret = _tp_append(extdata, 0x10, crypto->retry_scid.id, crypto->retry_scid.len);
    if (ret < 0) return ret;
  }

  // Flow control parameters — encode from connection's local_fc
  YAWT_Q_FlowControl_t *lfc = crypto->local_fc;
  struct { uint8_t id; uint64_t val; } fc_params[] = {
    { 0x01, lfc->max_idle_timeout },
    // Receive ceiling, not the send size. A conforming peer may send one
    // STREAM or CRYPTO frame up to this datagram. The reorder checks use the
    // same define. Path MTU picks what we send.
    { 0x03, YAWT_Q_MAX_RX_PKT_SIZE },
    { 0x04, lfc->max_data },
    { 0x05, lfc->max_stream_data_bidi_local },
    { 0x06, lfc->max_stream_data_bidi_remote },
    { 0x07, lfc->max_stream_data_uni },
    { 0x08, lfc->max_streams_bidi },
    { 0x09, lfc->max_streams_uni },
    { 0x0e, 2 }, // active_connection_id_limit (RFC 9000 §18.2: MUST be >= 2)
    { 0x20, lfc->max_datagram_frame_size },
  };
  for (size_t i = 0; i < sizeof(fc_params) / sizeof(fc_params[0]); i++) {
    uint8_t vbuf[8];
    uint64_t vlen;
    YAWT_Err_t err = YAWT_q_varint_encode(fc_params[i].val, vbuf, sizeof(vbuf), &vlen);
    if (err != YAWT_Q_OK) return -1;
    ret = _tp_append(extdata, fc_params[i].id, vbuf, vlen);
    if (ret < 0) return ret;
  }

  // RFC 9000 §18.2: disable_active_migration (0x0c) is server-only
  if (crypto->role == YAWT_Q_ROLE_SERVER) {
    ret = _tp_append(extdata, 0x0c, NULL, 0);
    if (ret < 0) return ret;
  }

  // draft-ietf-webtrans-http3 §3.1: both sides send empty reset_stream_at (0x17f7586d2cb571)
  // if WebTransport is enabled. (draft-ietf-quic-reliable-stream-reset §3)
  // Disabled for now - Firefox/neqo may not support this TP yet
  // const YAWT_WT_SecurityPolicy_t *wt_pol = YAWT_wt_security_get();
  // if (wt_pol->max_sessions > 0) {
  //   ret = _tp_append(extdata, 0x17f7586d2cb571, NULL, 0);
  //   if (ret < 0) return ret;
  // }

  return 0;
}

YAWT_Q_Crypto_t *YAWT_q_crypto_init(YAWT_Q_Con_Role_t role, YAWT_Q_Crypto_Cred_t *cred,
                    const YAWT_Q_Cid_t *original_dcid,
                    const YAWT_Q_Cid_t *our_cid,
                    YAWT_Q_FlowControl_t *local_fc,
                    YAWT_Q_FlowControl_t *peer_fc,
                    YAWT_Err_t *err) {

  if (!cred || !original_dcid || !our_cid || !local_fc || !peer_fc) {
    YAWT_LOG(YAWT_LOG_ERROR, "Invalid arguments to YAWT_q_crypto_init");
    if (err) *err = YAWT_Q_ERR_INVALID_PARAM;
    return NULL;
  }
  // Public entry: reject illegal CID lengths before copying them (RFC 9000
  // §5.1, max 20 — also bounds the cid_set memcpy below).
  if (original_dcid->len > YAWT_Q_CID_LEN || our_cid->len > YAWT_Q_CID_LEN) {
    YAWT_LOG(YAWT_LOG_ERROR, "YAWT_q_crypto_init: illegal CID length (odcid=%u ours=%u)",
             original_dcid->len, our_cid->len);
    if (err) *err = YAWT_Q_ERR_CID_TOO_LONG;
    return NULL;
  }

  YAWT_Q_Crypto_t *crypto = calloc(1, sizeof(YAWT_Q_Crypto_t));
  if (!crypto) {
    if (err) *err = YAWT_Q_ERR_ALLOC;
    return NULL;
  }
  int ret;
  crypto->role = role;
  crypto->local_fc = local_fc;
  crypto->peer_fc = peer_fc;
  crypto->rx_crypto_buf = ANB_slab_create(4096);
  YAWT_q_cid_set(&crypto->original_dcid, original_dcid->id, original_dcid->len);
  YAWT_q_cid_set(&crypto->our_cid, our_cid->id, our_cid->len);

  unsigned int flags = (role == YAWT_Q_ROLE_SERVER)
    ? GNUTLS_SERVER | GNUTLS_NO_AUTO_SEND_TICKET
    : GNUTLS_CLIENT;
  ret = gnutls_init(&crypto->session, flags);
  if (ret < 0) goto fail;

  // RFC 9001 §8.4: QUIC prohibits TLS 1.3 middlebox compatibility mode
  // (non-empty legacy_session_id / ChangeCipherSpec). %DISABLE_TLS13_COMPAT_MODE
  // makes GnuTLS send an empty legacy_session_id, as required for QUIC.
  ret = gnutls_priority_set_direct(crypto->session,
                                    "%DISABLE_TLS13_COMPAT_MODE:NORMAL:-VERS-ALL:+VERS-TLS1.3", NULL);
  if (ret < 0) goto fail;

  ret = gnutls_credentials_set(crypto->session, GNUTLS_CRD_CERTIFICATE,
                                cred->cred);
  if (ret < 0) goto fail;

  gnutls_session_set_ptr(crypto->session, crypto);

  gnutls_handshake_set_read_function(crypto->session, _on_handshake_read);
  gnutls_handshake_set_secret_function(crypto->session, _on_secret);
  gnutls_alert_set_read_function(crypto->session, _on_alert);

  // Set ALPN to "h3" (mandatory for HTTP/3 over QUIC)
  gnutls_datum_t alpn = { .data = (unsigned char *)"h3", .size = 2 };
  ret = gnutls_alpn_set_protocols(crypto->session, &alpn, 1, GNUTLS_ALPN_MANDATORY);
  if (ret < 0) goto fail;

  // Register QUIC transport parameters extension (RFC 9000 §18)
  // For client: send in ClientHello, receive in EncryptedExtensions
  // For server: receive in ClientHello, send in EncryptedExtensions
  unsigned int ext_flags = GNUTLS_EXT_FLAG_TLS
                         | GNUTLS_EXT_FLAG_CLIENT_HELLO
                         | GNUTLS_EXT_FLAG_EE;
  if (crypto->role == YAWT_Q_ROLE_SERVER) {
    ext_flags |= GNUTLS_EXT_FLAG_IGNORE_CLIENT_REQUEST;
  }
  ret = gnutls_session_ext_register(crypto->session,
                                     "QUIC Transport Parameters",
                                     QUIC_TP_EXT_TYPE,
                                     GNUTLS_EXT_APPLICATION,
                                     _tp_recv, _tp_send,
                                     NULL, NULL, NULL,
                                     ext_flags);
  if (ret < 0) goto fail;

  if (err) *err = YAWT_Q_OK;
  return crypto;

fail:
  YAWT_q_crypto_free(crypto);
  if (err) *err = YAWT_Q_ERR_INVALID_PARAM;
  return NULL;
}

void YAWT_q_crypto_free(YAWT_Q_Crypto_t *crypto) {
  if (!crypto) return;

  if (crypto->session) {
    gnutls_deinit(crypto->session);
    crypto->session = NULL;
  }

  for (int i = 0; i < 4; i++) {
    free(crypto->out_buf[i]);
    crypto->out_buf[i] = NULL;
    crypto->out_len[i] = 0;
  }
  if (crypto->rx_crypto_buf) {
    ANB_slab_destroy(crypto->rx_crypto_buf);
    crypto->rx_crypto_buf = NULL;
  }
  free(crypto);
}

int YAWT_q_crypto_start(YAWT_Q_Crypto_t *crypto) {
  int ret = gnutls_handshake(crypto->session);
  if (ret == GNUTLS_E_SUCCESS) {
    crypto->handshake_complete = 1;
    return 0;
  }
  if (ret == GNUTLS_E_AGAIN) {
    return 0; // normal — ClientHello buffered in out_buf
  }
  return ret; // error
}

void YAWT_q_crypto_set_hostname(YAWT_Q_Crypto_t *crypto, const char *hostname) {
  if (!crypto || !hostname) return;
  size_t len = strlen(hostname);
  if (len >= sizeof(crypto->hostname)) len = sizeof(crypto->hostname) - 1;
  memcpy(crypto->hostname, hostname, len);
  crypto->hostname[len] = '\0';
  if (crypto->role == YAWT_Q_ROLE_CLIENT && crypto->session) {
    gnutls_server_name_set(crypto->session, GNUTLS_NAME_DNS,
                            crypto->hostname, len);
    gnutls_session_set_verify_cert(crypto->session, crypto->hostname, 0);
  }
}

// Write contiguous data to GnuTLS and drive the handshake forward
static int _crypto_handshake_write(YAWT_Q_Crypto_t *crypto,
                                    YAWT_Q_Encryption_Level_t level,
                                    const uint8_t *data, size_t data_len) {
  int ret = gnutls_handshake_write(crypto->session,
                                    (gnutls_record_encryption_level_t)level,
                                    data, data_len);
  if (ret < 0) {
    YAWT_LOG(YAWT_LOG_ERROR, "handshake_write failed: %d (%s)", ret, gnutls_strerror(ret));
    return ret;
  }

  if (!crypto->handshake_complete) {
    ret = gnutls_handshake(crypto->session);
    if (ret == GNUTLS_E_SUCCESS) {
      YAWT_LOG(YAWT_LOG_INFO, "handshake complete");
      crypto->handshake_complete = 1;
      return 0;
    }
    if (ret == GNUTLS_E_AGAIN) {
      YAWT_LOG(YAWT_LOG_DEBUG, "handshake needs more data, out_buf: [%zu, %zu, %zu, %zu]",
               crypto->out_len[0], crypto->out_len[1], crypto->out_len[2], crypto->out_len[3]);
      return 0;
    }
    YAWT_LOG(YAWT_LOG_ERROR, "handshake failed: %d (%s)", ret, gnutls_strerror(ret));
    return ret;
  }

  return 0;
}

// rx_crypto_buf item: header, then len payload bytes. The slab moves
// items. A view points at the bytes after the header of the item just peeked.
typedef struct {
  uint8_t level;     // YAWT_Q_Encryption_Level_t
  uint64_t offset;
  uint64_t len;
} _CryptoReorderHdr;

static int _crypto_reorder_view(uint8_t *item, size_t item_size,
                                  _CryptoReorderHdr *hdr, uint8_t **bytes) {
  if (!item || !hdr || item_size < sizeof(*hdr)) return 0;
  memcpy(hdr, item, sizeof(*hdr));
  if (hdr->level > YAWT_Q_LEVEL_APPLICATION) return 0;
  if (hdr->len > item_size - sizeof(*hdr)) return 0;
  if (bytes) *bytes = item + sizeof(*hdr);
  return 1;
}

// Drain buffered out-of-order CRYPTO frames that are now contiguous.
//
// Fragments can be buffered in any order (peers may fragment and reorder the
// ClientHello arbitrarily), so a single forward pass over the FIFO is not
// enough: the fragment that becomes contiguous next may sit earlier in the
// queue than where the iterator currently is. We keep re-scanning until a full
// pass makes no progress. Popping while iterating is safe (deleted items are
// skipped), so matched items are popped inline.
static int _drain_crypto_buf(YAWT_Q_Crypto_t *crypto) {
  int progress = 1;
  while (progress) {
    progress = 0;
    ANB_SlabIter_t iter = {0};
    size_t item_size;
    uint8_t *item;
    while ((item = ANB_slab_peek_item_iter(crypto->rx_crypto_buf, &iter, &item_size)) != NULL) {
      _CryptoReorderHdr hdr;
      uint8_t *bytes = NULL;
      if (!_crypto_reorder_view(item, item_size, &hdr, &bytes)) {
        YAWT_LOG(YAWT_LOG_ERROR, "discarding undersized crypto reorder item (%zu)", item_size);
        ANB_slab_pop_item(crypto->rx_crypto_buf, &iter);
        progress = 1;
        continue;
      }
      YAWT_Q_Encryption_Level_t lvl = (YAWT_Q_Encryption_Level_t)hdr.level;

      uint64_t off = hdr.offset;
      uint64_t len = hdr.len;
      uint64_t end = off + len;

      // Fully duplicate data already consumed — drop it.
      if (end <= crypto->rx_crypto_next_offset[lvl]) {
        ANB_slab_pop_item(crypto->rx_crypto_buf, &iter);
        progress = 1;
        continue;
      }

      // Contiguous (possibly with an already-consumed prefix) — feed the tail.
      if (off <= crypto->rx_crypto_next_offset[lvl]) {
        uint64_t skip = crypto->rx_crypto_next_offset[lvl] - off;
        int ret = _crypto_handshake_write(crypto, lvl, bytes + skip, (size_t)(len - skip));
        if (ret < 0) return ret;
        crypto->rx_crypto_next_offset[lvl] = end;
        ANB_slab_pop_item(crypto->rx_crypto_buf, &iter);
        progress = 1;
      }
    }
  }
  return 0;
}

YAWT_Err_t YAWT_q_crypto_feed(YAWT_Q_Crypto_t *crypto,
                                    const YAWT_Q_Frame_t *frame) {
  YAWT_Q_Encryption_Level_t level = YAWT_q_pkt_type_to_level(frame->pkt_type);

  // A CRYPTO frame at a level whose keys are already retired (DONE) is a
  // benign retransmission: the peer hasn't yet seen our ACK / key discard.
  // RFC 9000 §12.4 — silently ignore rather than treat as a protocol error.
  if (crypto->level_keys[level].state == YAWT_Q_KEY_STATE_DONE) {
    YAWT_LOG(YAWT_LOG_DEBUG, "Ignoring CRYPTO frame at retired level %d", level);
    return YAWT_Q_OK;
  }
  // Reject CRYPTO frames at levels that were never activated.
  if (crypto->level_keys[level].state != YAWT_Q_KEY_STATE_ACTIVE) {
    YAWT_LOG(YAWT_LOG_WARN, "Rejecting CRYPTO frame at level %d (state=%d)",
              level, crypto->level_keys[level].state);
    return YAWT_Q_ERR_INVALID_PACKET;
  }

  uint64_t offset = frame->crypto.offset;
  uint64_t end = offset + frame->crypto.len;

  // Skip fully duplicate data
  if (end <= crypto->rx_crypto_next_offset[level]) return YAWT_Q_OK;

  // In-order (possibly with a partially-duplicate prefix): feed the new tail
  // directly to TLS. Peers may fragment/overlap CRYPTO ranges, so accept any
  // frame whose start is at or before the next expected offset.
  if (offset <= crypto->rx_crypto_next_offset[level]) {
    uint64_t skip = crypto->rx_crypto_next_offset[level] - offset;
    int ret = _crypto_handshake_write(crypto, level,
                                       frame->crypto.data + skip,
                                       frame->crypto.len - skip);
    if (ret < 0) {
      // Check if this was caused by a TLS alert
      if (crypto->last_tls_alert != 0) {
        return YAWT_Q_ERR_TLS_ALERT;
      }
      return YAWT_Q_ERR_INVALID_PACKET;
    }
    crypto->rx_crypto_next_offset[level] = end;

    // Check if any buffered frames are now contiguous
    int drain_ret = _drain_crypto_buf(crypto);
    if (drain_ret < 0) {
      if (crypto->last_tls_alert != 0) {
        return YAWT_Q_ERR_TLS_ALERT;
      }
      return YAWT_Q_ERR_INVALID_PACKET;
    }
    return YAWT_Q_OK;
  }

  // Out-of-order: buffer for later, enforcing security cap (RFC 9000 §21.6).
  // The per-frame ceiling is the datagram we advertise. The item is the
  // header plus the arrived bytes, not a fixed slot.
  if (frame->crypto.len > YAWT_Q_MAX_RX_PKT_SIZE) {
    YAWT_LOG(YAWT_LOG_ERROR,
             "CRYPTO frame at level %d is %lu bytes, exceeds %u, closing connection",
             level, frame->crypto.len, YAWT_Q_MAX_RX_PKT_SIZE);
    return YAWT_Q_ERR_CRYPTO_BUFFER_EXCEEDED;
  }
  if (frame->crypto.len > 0 && !frame->crypto.data) return YAWT_Q_ERR_INVALID_PACKET;
  size_t incoming = sizeof(_CryptoReorderHdr) + (size_t)frame->crypto.len;
  uint64_t cap = YAWT_q_security_get()->max_crypto_buffer_bytes;
  size_t buffered = ANB_slab_size(crypto->rx_crypto_buf);
  // alloc pads; one admit can pass the cap by < max_align. Fine: DDoS bound, not cumulative.
  if (cap > 0 && buffered + incoming > cap) {
    YAWT_LOG(YAWT_LOG_WARN, "CRYPTO buffer exceeded at level %d: %zu + %zu > %lu",
              level, buffered, incoming, cap);
    return YAWT_Q_ERR_CRYPTO_BUFFER_EXCEEDED;
  }
  YAWT_LOG(YAWT_LOG_DEBUG, "CRYPTO gap at level %d: expected %lu, got offset %lu — buffering",
            level, crypto->rx_crypto_next_offset[level], offset);

  uint8_t *slot = ANB_slab_alloc_item(crypto->rx_crypto_buf, incoming);
  if (!slot) {
    YAWT_LOG(YAWT_LOG_ERROR, "Failed to allocate CRYPTO buffer");
    return YAWT_Q_ERR_SHORT_BUFFER;
  }
  _CryptoReorderHdr *stored = (_CryptoReorderHdr *)slot;
  stored->level = (uint8_t)level;
  stored->offset = offset;
  stored->len = frame->crypto.len;
  if (frame->crypto.len > 0)
    memcpy(slot + sizeof(*stored), frame->crypto.data, (size_t)frame->crypto.len);

  // The frame we just buffered may itself bridge a gap (or another buffered
  // fragment might now be contiguous), so re-attempt the drain. Without this,
  // a chain-completing fragment that arrives in an all-out-of-order packet
  // would sit in the buffer forever because drain only runs after an in-order
  // write.
  int drain_ret = _drain_crypto_buf(crypto);
  if (drain_ret < 0) {
    if (crypto->last_tls_alert != 0) {
      return YAWT_Q_ERR_TLS_ALERT;
    }
    return YAWT_Q_ERR_INVALID_PACKET;
  }

  return YAWT_Q_OK;
}

const uint8_t *YAWT_q_crypto_pop_tx(YAWT_Q_Crypto_t *crypto, int level, size_t *out_len) {
  if (!crypto || level < 0 || level > 3 || crypto->out_len[level] == 0) {
    if (out_len) *out_len = 0;
    return NULL;
  }
  if (out_len) *out_len = crypto->out_len[level];
  const uint8_t *ptr = crypto->out_buf[level];
  crypto->out_len[level] = 0;
  return ptr;
}

int YAWT_q_crypto_random_nonce(void *buf, size_t len) {
  return gnutls_rnd(GNUTLS_RND_NONCE, buf, len);
}

// RFC 9001 §5.2 — Initial keys derived from client's Destination Connection ID.
// Salt: 0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a (20 bytes)
// Hash: SHA-256, Cipher: AES-128-GCM (hardcoded per spec)
//
// 1. initial_secret = HKDF-Extract(salt, client_dcid)
// 2. client_initial_secret = HKDF-Expand-Label(initial_secret, "client in", "", 32)
// 3. server_initial_secret = HKDF-Expand-Label(initial_secret, "server in", "", 32)
// 4. Derive key/iv/hp from each via _derive_pkt_keys()
//
// For a server: secret_read = client secret, secret_write = server secret.
// For a client: secret_read = server secret, secret_write = client secret.
int YAWT_q_crypto_derive_initial_keys(YAWT_Q_Crypto_t *crypto,
                                       const YAWT_Q_Cid_t *dcid) {
  // RFC 9000 §7.2 requires >= 8 bytes for a client's first Initial DCID
  // (enforced on server ingress and token open), but a server-chosen Retry
  // SCID may be 0..20 bytes (RFC 9000 §17.2.5, RFC 9001 §5.2).
  if (!crypto || !dcid || dcid->len > YAWT_Q_CID_LEN) return -1;
  // RFC 9001 §5.2 initial keys are always derived 
  // using HKDF-SHA256 with AES-128-GCM
  YAWT_Q_Level_Keys_t *keys = &crypto->level_keys[YAWT_Q_LEVEL_INITIAL];
  gnutls_mac_algorithm_t hash = GNUTLS_MAC_SHA256;
  const size_t hash_len = 32; // SHA-256 output
  const size_t key_len = 16;  // AES-128-GCM
  int ret;

  // Step 1: HKDF-Extract(salt, client_dcid) → initial_secret
  uint8_t initial_secret[32];
  gnutls_datum_t salt_d = { .data = (void *)INITIAL_SALT, .size = sizeof(INITIAL_SALT) };
  gnutls_datum_t dcid_d = { .data = (void *)dcid->id, .size = dcid->len };
  ret = gnutls_hkdf_extract(hash, &dcid_d, &salt_d, initial_secret);
  if (ret < 0) return ret;

  // Step 2: client_initial_secret
  uint8_t client_secret[32];
  ret = _hkdf_expand_label(hash, initial_secret, hash_len,
                            "client in", 9, client_secret, hash_len);
  if (ret < 0) return ret;

  // Step 3: server_initial_secret
  uint8_t server_secret[32];
  ret = _hkdf_expand_label(hash, initial_secret, hash_len,
                            "server in", 9, server_secret, hash_len);
  if (ret < 0) return ret;

  // Step 4: assign read/write based on role
  const uint8_t *read_secret = (crypto->role == YAWT_Q_ROLE_SERVER) ? client_secret : server_secret;
  const uint8_t *write_secret = (crypto->role == YAWT_Q_ROLE_SERVER) ? server_secret : client_secret;

  memcpy(keys->secret_read, read_secret, hash_len);
  memcpy(keys->secret_write, write_secret, hash_len);
  keys->secret_len = hash_len;
  keys->key_len = key_len;
  keys->aead_cipher = GNUTLS_CIPHER_AES_128_GCM; // RFC 9001 §5.2: Initial always AES-128-GCM

  // Step 5: derive packet keys
  ret = _derive_pkt_keys(keys, hash, 1);
  if (ret < 0) return ret;

  ret = _derive_pkt_keys(keys, hash, 0);
  if (ret < 0) return ret;

  keys->state = YAWT_Q_KEY_STATE_ACTIVE;

  return 0;
}

// RFC 9001 §5.4: header protection is a QUIC construction, not a TLS record
// operation, so the QUIC stack selects the mask primitive from the negotiated
// AEAD. AES-GCM/CCM use AES-ECB; ChaCha20-Poly1305 uses raw ChaCha20.
static gnutls_cipher_algorithm_t _hp_cipher_for_aead(gnutls_cipher_algorithm_t aead) {
  switch (aead) {
    case GNUTLS_CIPHER_AES_128_GCM:
    case GNUTLS_CIPHER_AES_128_CCM:       return GNUTLS_CIPHER_AES_128_CBC;
    case GNUTLS_CIPHER_AES_256_GCM:
    case GNUTLS_CIPHER_AES_256_CCM:       return GNUTLS_CIPHER_AES_256_CBC;
    case GNUTLS_CIPHER_CHACHA20_POLY1305: return GNUTLS_CIPHER_CHACHA20_32;
    default:                              return GNUTLS_CIPHER_UNKNOWN;
  }
}

// RFC 9001 §5.4.3: mask = AES-ECB(hp_key, sample). GnuTLS has no ECB mode;
// CBC with a zero IV on one block is equivalent.
// RFC 9001 §5.4.4: sample[0..3] is the little-endian block counter and
// sample[4..15] is the nonce. GnuTLS's CHACHA20_32 IV has exactly that 16-byte
// layout, and encrypting five zero bytes produces the mask.
int YAWT_q_crypto_hp_mask(gnutls_cipher_algorithm_t aead_cipher,
                          const uint8_t *hp_key, size_t hp_key_len,
                          const uint8_t sample[16], uint8_t mask[5]) {
  if (!hp_key || !sample || !mask) return -1;

  gnutls_cipher_algorithm_t hp_cipher = _hp_cipher_for_aead(aead_cipher);
  if (hp_cipher == GNUTLS_CIPHER_UNKNOWN) return -1;

  uint8_t iv_buf[16] = {0};
  uint8_t block[16] = {0};
  if (hp_cipher == GNUTLS_CIPHER_CHACHA20_32) {
    memcpy(iv_buf, sample, sizeof(iv_buf));
  } else {
    memcpy(block, sample, sizeof(block));
  }

  gnutls_datum_t key_d = { .data = (void *)hp_key, .size = hp_key_len };
  gnutls_datum_t iv_d = { .data = iv_buf, .size = sizeof(iv_buf) };
  gnutls_cipher_hd_t cipher;
  int ret = gnutls_cipher_init(&cipher, hp_cipher, &key_d, &iv_d);
  if (ret < 0) return ret;

  ret = gnutls_cipher_encrypt(cipher, block, sizeof(block));
  gnutls_cipher_deinit(cipher);
  if (ret < 0) return ret;

  memcpy(mask, block, 5);
  return 0;
}

// Remove header protection in-place (RFC 9001 §5.4).
// 1. Sample 16 bytes of ciphertext starting at pn_offset + 4
// 2. Expand the sample with the HP key → 5-byte mask
// 3. XOR mask[0] onto byte 0: & 0x0f for long headers, & 0x1f for short
// 4. Read the now-visible PN length from byte 0
// 5. XOR mask[1..pn_len] onto the PN bytes at pn_offset

int YAWT_q_crypto_unprotect_header(YAWT_Q_Packet_t *pkt, YAWT_Q_Crypto_t *crypto) {
  if (!pkt || !crypto) return -1;
  YAWT_Q_Encryption_Level_t level = YAWT_q_pkt_type_to_level(pkt->type);
  if (!YAWT_q_crypto_key_level_available(crypto, level)) return -1;
  const YAWT_Q_Level_Keys_t *keys = &crypto->level_keys[level];
  size_t pn_offset = pkt->pn_offset;
  uint8_t *packet = pkt->raw;
  size_t packet_len = (size_t)(pkt->payload + pkt->payload_len - packet);
  // Need at least pn_offset + 4 + 16 bytes for the sample
  if (pn_offset + 4 + 16 > packet_len) return -1;

  // Sample 16 bytes starting at pn_offset + 4
  const uint8_t *sample = packet + pn_offset + 4;

  uint8_t mask[5];
  int ret = YAWT_q_crypto_hp_mask(keys->aead_cipher, keys->hp_read,
                                  keys->key_len, sample, mask);
  if (ret < 0) return ret;

  // Unmask byte 0
  uint8_t reserved;
  if (packet[0] & 0x80) {
    // Long header: mask lower 4 bits
    packet[0] ^= (mask[0] & 0x0f);
    // RFC 9000 §17.2: reserved bits are mask 0x0c (bits 3-2)
    reserved = (packet[0] >> 2) & 3;
  } else {
    // Short header: mask lower 5 bits
    packet[0] ^= (mask[0] & 0x1f);
    // RFC 9000 §17.3.1: reserved bits are mask 0x18 (bits 4-3)
    reserved = (packet[0] >> 3) & 3;
  }
  pkt->reserved = reserved;
  pkt->reserved_zero = (reserved == 0) ? 1 : 0;

  // Read PN length from (now unmasked) byte 0
  uint8_t pn_len = (packet[0] & 0x03) + 1;

  // Unmask PN bytes
  for (uint8_t i = 0; i < pn_len; i++) {
    packet[pn_offset + i] ^= mask[1 + i];
  }

  return 0;
}

// AEAD decryption (RFC 9001 §5.3)
// 1. Construct 12-byte nonce: iv XOR (packet_number zero-padded to 12 bytes)
// 2. AAD = unprotected header bytes (byte 0 through end of PN field)
// 3. Ciphertext includes 16-byte GCM authentication tag at the end
// 4. gnutls_aead_cipher_decrypt() verifies tag and produces plaintext
// Decrypts in-place and updates pkt->payload / pkt->payload_len.
// Must be called after unprotect_header (needs true PN).
int YAWT_q_crypto_decrypt_payload(YAWT_Q_Packet_t *pkt, YAWT_Q_Crypto_t *crypto) {
  if (!pkt || !crypto) return -1;

  YAWT_Q_Encryption_Level_t level = YAWT_q_pkt_type_to_level(pkt->type);
  if (!YAWT_q_crypto_key_level_available(crypto, level)) return -1;
  const YAWT_Q_Level_Keys_t *keys = &crypto->level_keys[level];
  uint8_t *packet = pkt->raw;

  // AAD = header bytes (byte 0 through end of PN)
  size_t header_len = pkt->pn_offset + pkt->packet_number_length;
  // Ciphertext starts right after PN
  uint8_t *ciphertext = packet + header_len;
  size_t ciphertext_len = (size_t)(pkt->payload + pkt->payload_len - ciphertext);

  // Ciphertext must contain at least the 16-byte auth tag
  if (ciphertext_len < 16) return -1;

  uint8_t nonce[12];
  _build_nonce(keys->iv_read, pkt->packet_num, nonce);

  gnutls_aead_cipher_hd_t cipher;
  gnutls_datum_t key_d = { .data = (void *)keys->key_read, .size = keys->key_len };
  int ret = gnutls_aead_cipher_init(&cipher, keys->aead_cipher, &key_d);
  if (ret < 0) return ret;

  size_t tag_size = 16;
  size_t plaintext_len = ciphertext_len;
  ret = gnutls_aead_cipher_decrypt(cipher, nonce, 12,
                                    packet, header_len,
                                    tag_size,
                                    ciphertext, ciphertext_len,
                                    ciphertext, &plaintext_len);
  gnutls_aead_cipher_deinit(cipher);
  if (ret < 0) return ret;

  // Update payload to point to decrypted frames
  pkt->payload = ciphertext;
  pkt->payload_len = plaintext_len;
  return 0;
}

// Unprotect header + decrypt payload of a parsed packet in-place.
// 1. Header unprotection: unmasks byte 0 and PN bytes using HP key
// 2. Re-reads the true PN from the now-unmasked bytes
// 3. AEAD decrypts payload in-place (plaintext replaces ciphertext)
// 4. Updates common struct fields (packet_num, payload_len)
int YAWT_q_crypto_unprotect_packet(YAWT_Q_Packet_t *pkt, YAWT_Q_Crypto_t *crypto,
                                   uint64_t largest_pn) {

  if (!pkt || !crypto) return -1;

  if (pkt->type == YAWT_Q_PKT_TYPE_RETRY) return 0; // Retry — nothing to decrypt
  if (!pkt->raw || !pkt->payload || pkt->payload_len == 0) return -1;

  uint8_t *packet = pkt->raw;

  // Step 1: Header unprotection
  int ret = YAWT_q_crypto_unprotect_header(pkt, crypto);
  if (ret < 0) return ret;

  // Step 2: Re-read true PN length and truncated PN from unmasked bytes, then
  // reconstruct the full packet number (RFC 9000 Appendix A). The AEAD nonce is
  // built from the FULL PN, so this must happen before decrypt.
  pkt->packet_number_length = (packet[0] & 0x03) + 1;
  uint32_t truncated_pn = 0;
  for (uint8_t i = 0; i < pkt->packet_number_length; i++) {
    truncated_pn = (truncated_pn << 8) | packet[pkt->pn_offset + i];
  }
  pkt->packet_num = YAWT_q_decode_pn(largest_pn, truncated_pn, pkt->packet_number_length);

  // Step 3: AEAD decrypt
  ret = YAWT_q_crypto_decrypt_payload(pkt, crypto);
  if (ret < 0) return ret;

  YAWT_LOG(YAWT_LOG_DEBUG, "Decrypted %zu bytes (PN=%lu, pn_len=%u)",
           pkt->payload_len, pkt->packet_num, pkt->packet_number_length);
  return 0;
}

// Protect (encrypt + header protect) an outbound packet in-place (RFC 9001 §5.3, §5.4).
// The buffer layout on entry:
//   [header (pn_offset bytes)] [PN (pn_length bytes)] [plaintext] [16 bytes tag space]
// After AEAD encrypt:
//   [header] [PN] [ciphertext + tag]
// After header protection:
//   [masked header] [masked PN] [ciphertext + tag]
// Note: protect_packet takes a separate buffer+length (rather than using pkt->raw)
// because the encode path rebuilds packets from buffered frames with fresh PNs —
// the output buffer is owned by the encoder, not the packet struct.
int YAWT_q_crypto_protect_packet(uint8_t *packet, size_t packet_len,
                                  const YAWT_Q_Packet_t *pkt,
                                  YAWT_Q_Crypto_t *crypto) {
  YAWT_Q_Encryption_Level_t level = YAWT_q_pkt_type_to_level(pkt->type);
  if (!packet || !YAWT_q_crypto_key_level_available(crypto, level)) return -1;
  const YAWT_Q_Level_Keys_t *keys = &crypto->level_keys[level];

  size_t pn_offset = pkt->pn_offset;
  uint8_t pn_length = pkt->packet_number_length;
  uint64_t packet_num = pkt->packet_num;

  size_t header_len = pn_offset + pn_length;
  if (header_len >= packet_len) return -1;

  // Plaintext starts after header, ends 16 bytes before buffer end (tag space)
  size_t ciphertext_area = packet_len - header_len;
  if (ciphertext_area < 16) return -1; // need at least tag space
  size_t plaintext_len = ciphertext_area - 16;

  uint8_t nonce[12];
  _build_nonce(keys->iv_write, packet_num, nonce);

  // AEAD encrypt
  gnutls_aead_cipher_hd_t cipher;
  gnutls_datum_t key_d = { .data = (void *)keys->key_write, .size = keys->key_len };
  int ret = gnutls_aead_cipher_init(&cipher, keys->aead_cipher, &key_d);
  if (ret < 0) return ret;

  // Encrypt plaintext in-place. Output goes to same location (header_len offset).
  // gnutls_aead_cipher_encrypt writes ciphertext + tag.
  uint8_t *plaintext = packet + header_len;
  size_t out_len = ciphertext_area; // space for ciphertext + tag
  size_t tag_size = 16;

  ret = gnutls_aead_cipher_encrypt(cipher, nonce, 12,
                                    packet, header_len, // AAD = header
                                    tag_size,
                                    plaintext, plaintext_len,
                                    plaintext, &out_len);
  gnutls_aead_cipher_deinit(cipher);
  if (ret < 0) return ret;

  // Header protection mask (RFC 9001 §5.4); sample = pn_offset + 4.
  if (pn_offset + 4 + 16 > packet_len) return -1;
  const uint8_t *sample = packet + pn_offset + 4;

  uint8_t mask[5];
  ret = YAWT_q_crypto_hp_mask(keys->aead_cipher, keys->hp_write,
                              keys->key_len, sample, mask);
  if (ret < 0) return ret;

  // Mask byte 0
  if (packet[0] & 0x80) {
    // Long header: mask lower 4 bits
    packet[0] ^= (mask[0] & 0x0f);
  } else {
    // Short header: mask lower 5 bits
    packet[0] ^= (mask[0] & 0x1f);
  }

  // Mask PN bytes
  for (uint8_t i = 0; i < pn_length; i++) {
    packet[pn_offset + i] ^= mask[1 + i];
  }

  return 0;
}

int YAWT_q_crypto_is_handshake_complete(const YAWT_Q_Crypto_t *crypto) {
  return crypto ? crypto->handshake_complete : 0;
}

int YAWT_q_crypto_key_level_available(const YAWT_Q_Crypto_t *crypto, YAWT_Q_Encryption_Level_t level) {
  if (!crypto || level < 0 || level > 3) return 0;
  return crypto->level_keys[level].state != YAWT_Q_KEY_STATE_INACTIVE;
}

uint8_t YAWT_q_crypto_get_tls_alert(const YAWT_Q_Crypto_t *crypto) {
  return crypto ? crypto->last_tls_alert : 0;
}

void YAWT_q_crypto_clear_tls_alert(YAWT_Q_Crypto_t *crypto) {
  if (crypto) crypto->last_tls_alert = 0;
}

/* Retry transport-parameter wiring. The connection layer cannot see inside the
 * opaque crypto struct, so these setters record what _tp_send/_tp_recv need. */
void YAWT_q_crypto_set_retry(YAWT_Q_Crypto_t *crypto, const YAWT_Q_Cid_t *retry_scid) {
  if (!crypto || !retry_scid || retry_scid->len > YAWT_Q_CID_LEN) return;
  crypto->used_retry = true;
  crypto->retry_scid = *retry_scid;
}

void YAWT_q_crypto_note_peer_initial_scid(YAWT_Q_Crypto_t *crypto, const YAWT_Q_Cid_t *scid) {
  // First observation wins: RFC 9000 §7.3 binds initial_source_connection_id to
  // the peer's FIRST Initial, not to a later SCID we happened to adopt.
  if (!crypto || crypto->have_peer_initial_scid || !scid || scid->len > YAWT_Q_CID_LEN) return;
  crypto->peer_initial_scid = *scid;
  crypto->have_peer_initial_scid = true;
}

int YAWT_q_crypto_peer_initial_scid_differs(const YAWT_Q_Crypto_t *crypto,
                                            const YAWT_Q_Cid_t *scid) {
  if (!crypto || !crypto->have_peer_initial_scid || !scid) return 0;
  if (scid->len != crypto->peer_initial_scid.len) return 1;
  if (scid->len == 0) return 0;
  return memcmp(scid->id, crypto->peer_initial_scid.id, scid->len) != 0;
}

int YAWT_q_crypto_peer_initial_scid_seen(const YAWT_Q_Crypto_t *crypto) {
  return (crypto && crypto->have_peer_initial_scid) ? 1 : 0;
}

int YAWT_q_crypto_tp_error(const YAWT_Q_Crypto_t *crypto) {
  return crypto ? crypto->tp_error : 0;
}

/* Stateless Retry (RFC 9000 §8.1.2, RFC 9001 §5.8). Two secrets, and only one
 * is ours:
 *
 *   - The Retry Integrity Tag uses a fixed key and nonce that every QUIC v1
 *     implementation knows. It is not a secret. It proves the sender observed
 *     the client's Initial.
 *   - The address-validation token is sealed with a process-wide AES-128-GCM
 *     key drawn on first use. Only this process can open it. A per-connection
 *     key is impossible once the server forgets the connection, which is the
 *     point of Retry. A second process does not share the key.
 *
 * Token wire layout (type byte 0x01 is the cleartext prefix, outside the AEAD):
 *   0x01 || nonce[12] || AES-128-GCM(plaintext) || tag[16]
 * Plaintext:
 *   issued(IEEE 754 double, big-endian) | alen(1) | addr[alen] |
 *   odcid_len(1) | odcid | scid_len(1) | scid
 * addr is the caller's opaque peer blob. alen 0 is unbound. A one-byte alen
 * caps the blob at 255. Open refuses a token longer than YAWT_Q_DEFAULT_PKT_SIZE
 * before decrypt. */

#define YAWT_Q_RETRY_TOKEN_TTL   10.0
#define YAWT_Q_RETRY_TOKEN_SKEW  5.0
#define RETRY_KEY_LEN   16
#define RETRY_NONCE_LEN 12
#define RETRY_TAG_LEN   16
#define RETRY_TYPE_BYTE 0x01

static const uint8_t RETRY_INTEGRITY_KEY[16] = {
  0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
  0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e
};
static const uint8_t RETRY_INTEGRITY_IV[12] = {
  0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb
};

static const uint8_t *_retry_token_key(void) {
  static uint8_t key[RETRY_KEY_LEN];
  static bool ready;
  if (!ready) {
    if (gnutls_rnd(GNUTLS_RND_RANDOM, key, RETRY_KEY_LEN) < 0) return NULL;
    ready = true;
  }
  return key;
}

int YAWT_q_crypto_retry_integrity_tag(const uint8_t *body, size_t body_len,
                                      const YAWT_Q_Cid_t *odcid, uint8_t tag[16]) {
  if (!body || !odcid || !tag || odcid->len > YAWT_Q_CID_LEN) return -1;
  /* The tag covers the body. A body we cannot buffer is not one we can validate,
   * and it must not walk off this stack. Our own encode fits in a packet. */
  if (body_len > YAWT_Q_DEFAULT_PKT_SIZE) return -1;

  uint8_t aad[1 + YAWT_Q_CID_LEN + YAWT_Q_DEFAULT_PKT_SIZE];
  size_t aad_len = 0;
  aad[aad_len++] = odcid->len;
  memcpy(aad + aad_len, odcid->id, odcid->len);
  aad_len += odcid->len;
  memcpy(aad + aad_len, body, body_len);
  aad_len += body_len;

  gnutls_aead_cipher_hd_t hd;
  gnutls_datum_t key = { .data = (void *)RETRY_INTEGRITY_KEY, .size = RETRY_KEY_LEN };
  int ret = gnutls_aead_cipher_init(&hd, GNUTLS_CIPHER_AES_128_GCM, &key);
  if (ret < 0) return ret;

  uint8_t out[RETRY_TAG_LEN];
  size_t out_len = sizeof(out);
  ret = gnutls_aead_cipher_encrypt(hd, RETRY_INTEGRITY_IV, RETRY_NONCE_LEN,
                                   aad, aad_len, RETRY_TAG_LEN,
                                   (const uint8_t *)"", 0, out, &out_len);
  gnutls_aead_cipher_deinit(hd);
  if (ret < 0 || out_len != RETRY_TAG_LEN) return -1;
  memcpy(tag, out, RETRY_TAG_LEN);
  return 0;
}

int YAWT_q_crypto_retry_integrity_ok(const YAWT_Q_Cid_t *odcid, const uint8_t *pkt,
                                     size_t pkt_len) {
  if (!odcid || !pkt || pkt_len < RETRY_TAG_LEN + 1) return 0;
  size_t body_len = pkt_len - RETRY_TAG_LEN;
  uint8_t tag[RETRY_TAG_LEN];
  if (YAWT_q_crypto_retry_integrity_tag(pkt, body_len, odcid, tag) < 0) return 0;
  const uint8_t *recv_tag = pkt + body_len;
  uint8_t diff = 0;
  for (int i = 0; i < RETRY_TAG_LEN; i++) diff |= tag[i] ^ recv_tag[i];
  return diff == 0;
}

_Static_assert(sizeof(double) == sizeof(uint64_t), "issued timestamp is an 8-byte IEEE double");

static void _store_issued(uint8_t *dst, double now) {
  uint64_t bits;
  memcpy(&bits, &now, sizeof(bits));
  bits = htobe64(bits);
  memcpy(dst, &bits, sizeof(bits));
}

static double _load_issued(const uint8_t *src) {
  uint64_t bits;
  memcpy(&bits, src, sizeof(bits));
  bits = be64toh(bits);
  double now;
  memcpy(&now, &bits, sizeof(now));
  return now;
}

int YAWT_q_crypto_retry_token_seal(const YAWT_Q_RetryToken_t *tok,
                                   const void *addr, size_t addr_len,
                                   double now, uint8_t *out, size_t *out_len) {
  if (!tok || !out || !out_len || !isfinite(now)) return -1;
  const uint8_t *key = _retry_token_key();
  if (!key) return -1;
  if (tok->odcid.len > YAWT_Q_CID_LEN || tok->scid.len > YAWT_Q_CID_LEN) return -1;

  /* NULL or a zero length is unbound. A one-byte length prefix cannot carry
   * more than 255. A non-zero length with a NULL pointer is not a blob. */
  const uint8_t *ab = NULL;
  size_t alen = 0;
  if (addr && addr_len != 0) {
    if (addr_len > 255) return -1;
    ab = addr;
    alen = addr_len;
  }

  size_t n = sizeof(double) + 1 + alen + 1 + tok->odcid.len + 1 + tok->scid.len;
  uint8_t plain[n];
  size_t o = 0;
  _store_issued(plain + o, now); o += sizeof(double);
  plain[o++] = (uint8_t)alen;
  if (alen) { memcpy(plain + o, ab, alen); o += alen; }
  plain[o++] = tok->odcid.len;
  memcpy(plain + o, tok->odcid.id, tok->odcid.len); o += tok->odcid.len;
  plain[o++] = tok->scid.len;
  memcpy(plain + o, tok->scid.id, tok->scid.len); o += tok->scid.len;

  size_t cap = *out_len;
  size_t need = 1 + RETRY_NONCE_LEN + n + RETRY_TAG_LEN;
  if (cap < need) return -1;

  uint8_t *nonce = out + 1;
  if (gnutls_rnd(GNUTLS_RND_NONCE, nonce, RETRY_NONCE_LEN) < 0) return -1;

  gnutls_aead_cipher_hd_t hd;
  gnutls_datum_t key_d = { .data = (void *)key, .size = RETRY_KEY_LEN };
  int ret = gnutls_aead_cipher_init(&hd, GNUTLS_CIPHER_AES_128_GCM, &key_d);
  if (ret < 0) return ret;

  out[0] = RETRY_TYPE_BYTE;
  uint8_t *ct = out + 1 + RETRY_NONCE_LEN;
  size_t ct_len = n + RETRY_TAG_LEN;
  ret = gnutls_aead_cipher_encrypt(hd, nonce, RETRY_NONCE_LEN,
                                   (const uint8_t *)"", 0, RETRY_TAG_LEN,
                                   plain, n, ct, &ct_len);
  gnutls_aead_cipher_deinit(hd);
  if (ret < 0) return ret;
  if (ct_len != n + RETRY_TAG_LEN) return -1;

  *out_len = 1 + RETRY_NONCE_LEN + ct_len;
  return 0;
}

YAWT_Q_RetryToken_Result_t YAWT_q_crypto_retry_token_open(const uint8_t *token, size_t len,
                                                          const void *addr, size_t addr_len,
                                                          const YAWT_Q_Cid_t *dcid,
                                                          double now, YAWT_Q_RetryToken_t *out) {
  if (!token || len < 1) return YAWT_Q_RETRY_TOKEN_EMPTY;

  /* Not our Retry type: NEW_TOKEN or garbage. §8.1.3: proceed as if unvalidated
   * and send a Retry. The client has not seen one from us, so it will accept it.
   * This is not INVALID_TOKEN. */
  if (token[0] != RETRY_TYPE_BYTE) return YAWT_Q_RETRY_TOKEN_OTHER;
  if (len < 1 + RETRY_NONCE_LEN + RETRY_TAG_LEN) return YAWT_Q_RETRY_TOKEN_INVALID;
  if (len > YAWT_Q_DEFAULT_PKT_SIZE) return YAWT_Q_RETRY_TOKEN_INVALID;

  const uint8_t *key = _retry_token_key();
  if (!key) return YAWT_Q_RETRY_TOKEN_OTHER;

  size_t ct_len = len - 1 - RETRY_NONCE_LEN;
  size_t plain_len = ct_len - RETRY_TAG_LEN;

  uint8_t plain[YAWT_Q_DEFAULT_PKT_SIZE];
  gnutls_aead_cipher_hd_t hd;
  gnutls_datum_t key_d = { .data = (void *)key, .size = RETRY_KEY_LEN };
  int ret = gnutls_aead_cipher_init(&hd, GNUTLS_CIPHER_AES_128_GCM, &key_d);
  if (ret < 0) return YAWT_Q_RETRY_TOKEN_INVALID;

  const uint8_t *nonce = token + 1;
  const uint8_t *ct = token + 1 + RETRY_NONCE_LEN;
  size_t got = sizeof(plain);
  ret = gnutls_aead_cipher_decrypt(hd, nonce, RETRY_NONCE_LEN,
                                   (const uint8_t *)"", 0, RETRY_TAG_LEN,
                                   ct, ct_len, plain, &got);
  gnutls_aead_cipher_deinit(hd);

  /* AEAD failure: not a token this process sealed, or a tampered one. The client
   * has not seen a Retry, so a fresh Retry is the right answer (§8.1.3). */
  if (ret < 0) return YAWT_Q_RETRY_TOKEN_OTHER;

  /* Decrypted, so it is ours. Any failure from here is INVALID: the client will
   * not accept a second Retry. A walk that stops early would ignore a tail we
   * did not seal. */
  if (got != plain_len) return YAWT_Q_RETRY_TOKEN_INVALID;
  size_t n = 0;
  if (got < sizeof(double) + 1) return YAWT_Q_RETRY_TOKEN_INVALID;
  double issued = _load_issued(plain + n); n += sizeof(double);
  uint8_t alen = plain[n++];
  if (got < n + alen) return YAWT_Q_RETRY_TOKEN_INVALID;
  const uint8_t *bound = plain + n; n += alen;

  YAWT_Q_RetryToken_t tok;
  memset(&tok, 0, sizeof(tok));
  tok.issued = issued;

  if (got < n + 1) return YAWT_Q_RETRY_TOKEN_INVALID;
  tok.odcid.len = plain[n++];
  if (tok.odcid.len > YAWT_Q_CID_LEN || got < n + tok.odcid.len) return YAWT_Q_RETRY_TOKEN_INVALID;
  memcpy(tok.odcid.id, plain + n, tok.odcid.len); n += tok.odcid.len;

  if (got < n + 1) return YAWT_Q_RETRY_TOKEN_INVALID;
  tok.scid.len = plain[n++];
  if (tok.scid.len > YAWT_Q_CID_LEN || got < n + tok.scid.len) return YAWT_Q_RETRY_TOKEN_INVALID;
  memcpy(tok.scid.id, plain + n, tok.scid.len); n += tok.scid.len;
  if (n != got) return YAWT_Q_RETRY_TOKEN_INVALID;

  /* A NaN now never compares true, so it would accept a token that must expire. */
  if (!isfinite(now) || !isfinite(tok.issued)) return YAWT_Q_RETRY_TOKEN_INVALID;
  if (now > tok.issued + YAWT_Q_RETRY_TOKEN_TTL) return YAWT_Q_RETRY_TOKEN_INVALID;
  if (tok.issued > now + YAWT_Q_RETRY_TOKEN_SKEW) return YAWT_Q_RETRY_TOKEN_INVALID;

  if (alen) {
    if (!addr || addr_len != alen || memcmp(addr, bound, alen) != 0)
      return YAWT_Q_RETRY_TOKEN_INVALID;
  }

  // RFC 9000 §7.2: the client's original DCID must be at least 8 bytes.
  if (tok.odcid.len < 8) return YAWT_Q_RETRY_TOKEN_INVALID;
  if (tok.scid.len == 0) return YAWT_Q_RETRY_TOKEN_INVALID;
  if (tok.scid.len == tok.odcid.len && memcmp(tok.scid.id, tok.odcid.id, tok.scid.len) == 0)
    return YAWT_Q_RETRY_TOKEN_INVALID;

  /* The retried Initial must be addressed to the CID this token advertised
   * (§17.2.5.3). A token presented under any other DCID would register the
   * advertised CID with keys for a different one. */
  if (!dcid || dcid->len != tok.scid.len ||
      memcmp(dcid->id, tok.scid.id, tok.scid.len) != 0)
    return YAWT_Q_RETRY_TOKEN_INVALID;

  if (out) *out = tok;
  return YAWT_Q_RETRY_TOKEN_VALID;
}



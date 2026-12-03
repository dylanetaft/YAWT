/*
 * src/retry.c — stateless Retry: token seal/open and the Retry Integrity Tag.
 *
 * Two distinct secrets, and only one is ours (RFC 9000 §8.1.2, RFC 9001 §5.8):
 *
 *   - The Retry Integrity Tag uses a FIXED key and nonce that every QUIC v1
 *     implementation knows. It is not a secret; it only proves the sender
 *     observed the client's Initial and lets a corrupted Retry be dropped.
 *   - The address-validation token is sealed with a process-wide AES-128-GCM key
 *     drawn on first use. Only this process can open it, so it is what actually
 *     validates the client address. It is not written anywhere except as
 *     ciphertext.
 *
 * The key is deliberately not per-connection: a per-connection key is impossible
 * once the server forgets the connection (which is the entire point of Retry),
 * and per-listener would not be an isolation boundary — con_rx is already scoped
 * to a listener before any token is opened. A second process does not share the
 * key, so a retried Initial that lands elsewhere fails to open; with a short TTL
 * that is acceptable for now.
 */
#include "retry.h"
#include "crypt.h"
#include "quic_connection.h"
#include "logger.h"

#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <errno.h>
#include <endian.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <gnutls/crypto.h>

/* Retry tokens are returned immediately by clients (RFC 9000 §8.1.4), so a short
 * window bounds replay while surviving one lost round trip. */
#define YAWT_Q_RETRY_TOKEN_TTL   10.0
/* Clock-skew tolerance on the issued-time check: a token from slightly in the
 * future is not yet forgery, but a large forward jump is. */
#define YAWT_Q_RETRY_TOKEN_SKEW  5.0

#define RETRY_KEY_LEN   16   /* AES-128-GCM */
#define RETRY_NONCE_LEN 12
#define RETRY_TAG_LEN   16

/* Token wire layout (plaintext byte 0x01 is the cleartext type prefix):
 *   0x01 || nonce[12] || AES-128-GCM(plaintext) || tag[16]
 * The plaintext itself:
 *   issued(8) | family(1) | alen(1) | addr[alen] | port(2) |
 *   odcid_len(1) | odcid | scid_len(1) | scid
 * IPv4 + two 20-byte CIDs lands at ~107 bytes total — small enough that the
 * client's ClientHello still fits one padded Initial (§14.1). */
#define RETRY_TYPE_BYTE   0x01
#define RETRY_PLAIN_MAX   (8 + 1 + 1 + 16 + 2 + 1 + YAWT_Q_CID_LEN + 1 + YAWT_Q_CID_LEN)

/* RFC 9001 §5.8 — fixed Retry key/nonce, derived from the standard secret via
 * HKDF-Expand-Label "quic key"/"quic iv". Hardcoded so no HKDF runs per packet. */
static const uint8_t RETRY_INTEGRITY_KEY[16] = {
  0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
  0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e
};
static const uint8_t RETRY_INTEGRITY_IV[12] = {
  0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb
};

const uint8_t *YAWT_q_retry_key(void) {
  static uint8_t key[RETRY_KEY_LEN];
  static bool ready;
  if (!ready) {
    if (gnutls_rnd(GNUTLS_RND_RANDOM, key, RETRY_KEY_LEN) < 0) return NULL;
    ready = true;
  }
  return key;
}

/* Pull the address family, raw address bytes, and port out of the opaque
 * sockaddr. QUIC otherwise never inspects peer addresses; this is the one place
 * the token path must, to bind a token to the source that received it. */
static int _addr_split(const YAWT_Q_PeerAddr_t *peer, uint8_t *family,
                       const uint8_t **addr, uint8_t *alen, uint16_t *port) {
  *family = 0; *alen = 0; *addr = NULL; *port = 0;
  if (!peer || !peer->addr || peer->len == 0) return 0;   /* unbound token */
  const struct sockaddr *sa = (const struct sockaddr *)peer->addr;
  if (sa->sa_family == AF_INET && peer->len >= sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
    *family = 4; *alen = 4; *addr = (const uint8_t *)&s4->sin_addr; *port = s4->sin_port;
    return 1;
  }
  if (sa->sa_family == AF_INET6 && peer->len >= sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
    *family = 6; *alen = 16; *addr = (const uint8_t *)&s6->sin6_addr; *port = s6->sin6_port;
    return 1;
  }
  return 0;
}

/* AEAD helper shared by build and verify: the Retry Integrity Tag is the 16-byte
 * GCM tag over (odcid prefix || body) with an empty plaintext. */
static int _retry_integrity_tag(const uint8_t *body, size_t body_len,
                                const YAWT_Q_Cid_t *odcid, uint8_t tag[16]) {
  uint8_t aad[1 + YAWT_Q_CID_LEN + YAWT_Q_MAX_PKT_SIZE];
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

  /* Empty plaintext: the AEAD output is just the tag. */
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

int YAWT_q_retry_token_seal(const YAWT_Q_RetryToken_t *tok, const YAWT_Q_PeerAddr_t *peer,
                            uint8_t *out, size_t *out_len) {
  if (!tok || !out || !out_len) return -1;
  const uint8_t *key = YAWT_q_retry_key();
  if (!key) return -1;
  if (tok->odcid.len > YAWT_Q_CID_LEN || tok->scid.len > YAWT_Q_CID_LEN) return -1;

  /* Bind the token to the address that received the Retry, and stamp now. The
   * caller's odcid/scid carry through; the issued/addr fields are ours to set. */
  YAWT_Q_RetryToken_t bound = *tok;
  bound.issued = (uint64_t)time(NULL);
  uint8_t fam; const uint8_t *aptr; uint8_t al; uint16_t port;
  _addr_split(peer, &fam, &aptr, &al, &port);
  bound.family = fam;
  bound.addr_len = al;
  bound.port = port;
  if (al) memcpy(bound.addr, aptr, al);

  uint8_t plain[RETRY_PLAIN_MAX];
  size_t n = 0;
  uint64_t issued_be = htobe64(bound.issued);
  memcpy(plain + n, &issued_be, 8); n += 8;
  plain[n++] = bound.family;
  plain[n++] = bound.addr_len;
  if (bound.addr_len) { memcpy(plain + n, bound.addr, bound.addr_len); n += bound.addr_len; }
  plain[n++] = (uint8_t)(bound.port >> 8);
  plain[n++] = (uint8_t)(bound.port & 0xff);
  plain[n++] = bound.odcid.len;
  memcpy(plain + n, bound.odcid.id, bound.odcid.len); n += bound.odcid.len;
  plain[n++] = bound.scid.len;
  memcpy(plain + n, bound.scid.id, bound.scid.len); n += bound.scid.len;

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
  size_t ct_len = n + RETRY_TAG_LEN;   /* space reserved for ciphertext + tag */
  ret = gnutls_aead_cipher_encrypt(hd, nonce, RETRY_NONCE_LEN,
                                   (const uint8_t *)"", 0, RETRY_TAG_LEN,
                                   plain, n, ct, &ct_len);
  gnutls_aead_cipher_deinit(hd);
  if (ret < 0) return ret;
  if (ct_len != n + RETRY_TAG_LEN) return -1;

  *out_len = 1 + RETRY_NONCE_LEN + ct_len;
  return 0;
}

YAWT_Q_RetryToken_Result_t YAWT_q_retry_token_open(const uint8_t *token, size_t len,
                                                   const YAWT_Q_PeerAddr_t *peer_addr,
                                                   const YAWT_Q_Cid_t *dcid,
                                                   double now, YAWT_Q_RetryToken_t *out) {
  if (!token || len < 1) return YAWT_Q_RETRY_TOKEN_EMPTY;

  /* A token we do not recognize (not our Retry type) means the client came from
   * a NEW_TOKEN or some other path. §8.1.3: proceed as if unvalidated — send a
   * Retry. This is not the INVALID_TOKEN case; the client has not seen a Retry
   * from us yet, so it will accept one. */
  if (token[0] != RETRY_TYPE_BYTE) return YAWT_Q_RETRY_TOKEN_OTHER;
  if (len < 1 + RETRY_NONCE_LEN + RETRY_TAG_LEN) return YAWT_Q_RETRY_TOKEN_INVALID;

  const uint8_t *key = YAWT_q_retry_key();
  if (!key) return YAWT_Q_RETRY_TOKEN_OTHER;   /* no key: cannot validate, retry */

  size_t ct_len = len - 1 - RETRY_NONCE_LEN;   /* ciphertext || tag */
  size_t plain_len = ct_len - RETRY_TAG_LEN;   /* GCM tag sits at the end */
  if (plain_len > RETRY_PLAIN_MAX) return YAWT_Q_RETRY_TOKEN_INVALID;

  uint8_t plain[RETRY_PLAIN_MAX];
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

  /* AEAD failure = not a token this process sealed (or a tampered one). Treat
   * as "other": we cannot prove it is ours, and the client has not seen a Retry,
   * so a fresh Retry is the right, latency-friendly answer (§8.1.3). */
  if (ret < 0) return YAWT_Q_RETRY_TOKEN_OTHER;

  /* Decrypted, so it is ours. Any failure from here is an INVALID Retry token:
   * the client will not accept a second Retry, so the caller sends INVALID_TOKEN. */
  size_t n = 0;
  if (plain_len < 8 + 1 + 1) return YAWT_Q_RETRY_TOKEN_INVALID;
  uint64_t issued_be;
  memcpy(&issued_be, plain + n, 8); n += 8;
  uint8_t family = plain[n++];
  uint8_t alen = plain[n++];
  if (alen > 16 || plain_len < n + alen + 2) return YAWT_Q_RETRY_TOKEN_INVALID;

  YAWT_Q_RetryToken_t tok;
  memset(&tok, 0, sizeof(tok));
  tok.issued = be64toh(issued_be);
  tok.family = family;
  tok.addr_len = alen;
  if (alen) { memcpy(tok.addr, plain + n, alen); n += alen; }
  tok.port = (uint16_t)((plain[n] << 8) | plain[n + 1]); n += 2;

  if (plain_len < n + 1) return YAWT_Q_RETRY_TOKEN_INVALID;
  tok.odcid.len = plain[n++];
  if (tok.odcid.len > YAWT_Q_CID_LEN || plain_len < n + tok.odcid.len) return YAWT_Q_RETRY_TOKEN_INVALID;
  memcpy(tok.odcid.id, plain + n, tok.odcid.len); n += tok.odcid.len;

  if (plain_len < n + 1) return YAWT_Q_RETRY_TOKEN_INVALID;
  tok.scid.len = plain[n++];
  if (tok.scid.len > YAWT_Q_CID_LEN || plain_len < n + tok.scid.len) return YAWT_Q_RETRY_TOKEN_INVALID;
  memcpy(tok.scid.id, plain + n, tok.scid.len); n += tok.scid.len;

  /* Expiry: Retry tokens are short-lived (RFC 9000 §8.1.4). */
  double wall = (double)time(NULL);
  if (wall > (double)tok.issued + YAWT_Q_RETRY_TOKEN_TTL) return YAWT_Q_RETRY_TOKEN_INVALID;
  if ((double)tok.issued > wall + YAWT_Q_RETRY_TOKEN_SKEW) return YAWT_Q_RETRY_TOKEN_INVALID;

  /* Address bind: the retried Initial must come from the address that received
   * the Retry. If we bound an address at seal time, it must match now. */
  uint8_t fam; const uint8_t *aptr; uint8_t al; uint16_t port;
  _addr_split(peer_addr, &fam, &aptr, &al, &port);
  if (tok.addr_len) {
    if (fam != tok.family || al != tok.addr_len || port != tok.port)
      return YAWT_Q_RETRY_TOKEN_INVALID;
    if (memcmp(aptr, tok.addr, al) != 0) return YAWT_Q_RETRY_TOKEN_INVALID;
  }

  /* Token-internal sanity: an empty scid would leave nothing to route by, and a
   * scid equal to odcid is what the client is told to discard (§17.2.5.1). */
  if (tok.scid.len == 0) return YAWT_Q_RETRY_TOKEN_INVALID;
  if (tok.scid.len == tok.odcid.len && memcmp(tok.scid.id, tok.odcid.id, tok.scid.len) == 0)
    return YAWT_Q_RETRY_TOKEN_INVALID;

  /* The retried Initial must be addressed to the CID this token advertised
   * (RFC 9000 §17.2.5.3). The caller builds the connection from tok.scid but
   * derives Initial keys from the packet's DCID, so a token presented under any
   * other DCID would register the advertised CID with keys for a different one —
   * poisoning the slot the honest retried Initial needs. Fail closed on NULL. */
  if (!dcid || dcid->len != tok.scid.len ||
      memcmp(dcid->id, tok.scid.id, tok.scid.len) != 0)
    return YAWT_Q_RETRY_TOKEN_INVALID;

  if (out) *out = tok;
  return YAWT_Q_RETRY_TOKEN_VALID;
}

int YAWT_q_retry_build(const YAWT_Q_Cid_t *odcid, uint32_t version,
                       const YAWT_Q_Cid_t *dcid, const YAWT_Q_Cid_t *scid,
                       const uint8_t *token, size_t token_len,
                       uint8_t *buf, size_t buf_len) {
  if (!odcid || !dcid || !scid || !token || !buf) return -1;
  size_t need = 1 + 4 + 1 + dcid->len + 1 + scid->len + token_len + RETRY_TAG_LEN;
  if (buf_len < need) return -1;

  size_t c = 0;
  buf[c++] = 0xC0 | (YAWT_Q_PKT_RETRY << 4);   /* long form, fixed bit, type 3, unused=0 */
  buf[c++] = (uint8_t)(version >> 24);
  buf[c++] = (uint8_t)(version >> 16);
  buf[c++] = (uint8_t)(version >> 8);
  buf[c++] = (uint8_t)(version);
  buf[c++] = dcid->len;
  memcpy(buf + c, dcid->id, dcid->len); c += dcid->len;
  buf[c++] = scid->len;
  memcpy(buf + c, scid->id, scid->len); c += scid->len;
  memcpy(buf + c, token, token_len); c += token_len;

  uint8_t tag[RETRY_TAG_LEN];
  if (_retry_integrity_tag(buf, c, odcid, tag) < 0) return -1;
  memcpy(buf + c, tag, RETRY_TAG_LEN); c += RETRY_TAG_LEN;
  return (int)c;
}

int YAWT_q_retry_integrity_ok(const YAWT_Q_Cid_t *odcid, const uint8_t *pkt, size_t pkt_len) {
  if (!odcid || !pkt || pkt_len < RETRY_TAG_LEN + 1) return 0;
  size_t body_len = pkt_len - RETRY_TAG_LEN;
  uint8_t tag[RETRY_TAG_LEN];
  if (_retry_integrity_tag(pkt, body_len, odcid, tag) < 0) return 0;
  /* Compare the recomputed tag to the received one. Equal-length, fixed 16. */
  const uint8_t *recv_tag = pkt + body_len;
  uint8_t diff = 0;
  for (int i = 0; i < RETRY_TAG_LEN; i++) diff |= tag[i] ^ recv_tag[i];
  return diff == 0;
}

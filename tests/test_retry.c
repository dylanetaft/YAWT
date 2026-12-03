#include "unity.h"
#include "quic.h"
#include "retry.h"
#include "quic_connection.h"
#include "crypt.h"
#include "test_retry.h"
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <gnutls/gnutls.h>

/*
 * tests/test_retry.c — the stateless Retry primitives (RFC 9000 §8.1.2,
 * RFC 9001 §5.8). These are protocol functions, not test scaffolding: the
 * integrity tag is checked against the RFC's own worked vector, and the token
 * seal/open round trip exercises the process key, the AEAD, the type-byte
 * classification, the address bind, and the expiry branch.
 */

static void hex_to_bytes(const char *hex, uint8_t *out, size_t *out_len) {
  size_t n = 0;
  for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
    char b[3] = { hex[i], hex[i + 1], 0 };
    out[n++] = (uint8_t)strtol(b, NULL, 16);
  }
  *out_len = n;
}

static YAWT_Q_PeerAddr_t ipv4(const char *ip, uint16_t port) {
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons(port);
  inet_pton(AF_INET, ip, &sa.sin_addr);
  YAWT_Q_PeerAddr_t p = { .addr = malloc(sizeof(sa)), .len = sizeof(sa) };
  memcpy(p.addr, &sa, sizeof(sa));
  return p;
}

/* RFC 9001 §5.8 / Appendix A.4 — the canonical Retry. The integrity check covers
 * the client-chosen DCID 0x8394c8f03e515708 even though the packet itself carries
 * a zero-length Destination Connection ID. The final 16 bytes are the tag. */
static void test_retry_integrity_rfc_vector(void) {
  uint8_t odcid_b[20]; size_t odcid_len;
  hex_to_bytes("8394c8f03e515708", odcid_b, &odcid_len);
  YAWT_Q_Cid_t odcid = { .len = (uint8_t)odcid_len };
  memcpy(odcid.id, odcid_b, odcid_len);

  uint8_t pkt[64]; size_t pkt_len;
  hex_to_bytes("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba",
               pkt, &pkt_len);

  TEST_ASSERT_EQUAL_INT(1, YAWT_q_retry_integrity_ok(&odcid, pkt, pkt_len));

  /* A single flipped bit in the token must break the tag — proof the check is
   * real, not a stub, and that a corrupted Retry is discarded (§17.2.5.2). */
  pkt[15] ^= 0x01;
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_retry_integrity_ok(&odcid, pkt, pkt_len));
  pkt[15] ^= 0x01;

  /* Wrong ODCID (a different first-Initial DCID) must also fail: the tag binds
   * the Retry to the Initial it answers, so only an observer of that Initial —
   * not a spoofing attacker — can mint it. */
  YAWT_Q_Cid_t wrong = odcid;
  wrong.id[0] ^= 0xff;
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_retry_integrity_ok(&wrong, pkt, pkt_len));
}

static void test_retry_build_verifies_and_advertises_scid(void) {
  YAWT_Q_Cid_t odcid = { .len = 8 };
  for (int i = 0; i < 8; i++) odcid.id[i] = (uint8_t)(0x10 + i);
  YAWT_Q_Cid_t dcid = { .len = 8 };   /* client's SCID: where we send the Retry */
  for (int i = 0; i < 8; i++) dcid.id[i] = (uint8_t)(0x40 + i);
  YAWT_Q_Cid_t scid = { .len = 8 };   /* our advertised CID: must differ from odcid */
  for (int i = 0; i < 8; i++) scid.id[i] = (uint8_t)(0x70 + i);

  uint8_t token[32];
  for (size_t i = 0; i < sizeof(token); i++) token[i] = (uint8_t)i;

  uint8_t buf[YAWT_Q_MAX_PKT_SIZE];
  int n = YAWT_q_retry_build(&odcid, 0x00000001, &dcid, &scid, token, sizeof(token),
                             buf, sizeof(buf));
  TEST_ASSERT_TRUE(n > 0);

  /* Self-verifies under the fixed Retry key. */
  TEST_ASSERT_EQUAL_INT(1, YAWT_q_retry_integrity_ok(&odcid, buf, (size_t)n));

  /* Header byte is the Retry long packet type (0x f0..0xff nibble). */
  TEST_ASSERT_EQUAL_UINT8(0xf0, buf[0] & 0xf0);
  /* Source Connection ID advertised in the packet is scid, not odcid. */
  size_t off = 1 + 4 + 1 + dcid.len + 1;   /* b0 + version + dcidlen + dcid + scidlen */
  TEST_ASSERT_EQUAL_UINT8(scid.len, buf[1 + 4 + 1 + dcid.len]);
  TEST_ASSERT_EQUAL_MEMORY(scid.id, buf + off, scid.len);
}

static void test_retry_token_roundtrip(void) {
  YAWT_Q_RetryToken_t in;
  memset(&in, 0, sizeof(in));
  in.odcid.len = 8;
  for (int i = 0; i < 8; i++) in.odcid.id[i] = (uint8_t)(0x11 * (i + 1));
  in.scid.len = 20;
  for (int i = 0; i < 20; i++) in.scid.id[i] = (uint8_t)(0x20 + i);

  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.7", 44333);
  uint8_t token[YAWT_Q_MAX_PKT_SIZE];
  size_t token_len = sizeof(token);
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_retry_token_seal(&in, &peer, token, &token_len));

  /* Type byte sits in the clear and marks this as our Retry token (§8.1.1). */
  TEST_ASSERT_EQUAL_UINT8(0x01, token[0]);

  YAWT_Q_RetryToken_t out;
  YAWT_Q_RetryToken_Result_t r = YAWT_q_retry_token_open(token, token_len, &peer, &in.scid, 0, &out);
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_VALID, r);
  TEST_ASSERT_EQUAL_UINT8(in.scid.len, out.scid.len);
  TEST_ASSERT_EQUAL_MEMORY(in.scid.id, out.scid.id, in.scid.len);
  TEST_ASSERT_EQUAL_UINT8(in.odcid.len, out.odcid.len);
  TEST_ASSERT_EQUAL_MEMORY(in.odcid.id, out.odcid.id, in.odcid.len);
  free(peer.addr);
}

static void test_retry_token_other_and_invalid(void) {
  YAWT_Q_RetryToken_t in;
  memset(&in, 0, sizeof(in));
  in.scid.len = 20;
  memset(in.scid.id, 0xAB, 20);
  in.odcid.len = 8;
  memset(in.odcid.id, 0xCD, 8);

  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.9", 40000);
  uint8_t token[YAWT_Q_MAX_PKT_SIZE];
  size_t token_len = sizeof(token);
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_retry_token_seal(&in, &peer, token, &token_len));

  /* Empty token -> caller mints a fresh Retry. */
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_EMPTY,
                        YAWT_q_retry_token_open(NULL, 0, &peer, &in.scid, 0, NULL));

  /* A token that is not our Retry type (a future NEW_TOKEN, or garbage) is
   * classified OTHER: the client has not seen a Retry yet, so Retry again rather
   * than INVALID_TOKEN (§8.1.3). */
  uint8_t other[40];
  memset(other, 0x02, sizeof(other));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_OTHER,
                        YAWT_q_retry_token_open(other, sizeof(other), &peer, &in.scid, 0, NULL));

  /* Tampered ciphertext fails the AEAD, so we cannot prove it is ours -> OTHER,
   * NOT INVALID. INVALID means "the client spent its Retry on a bad token";
   * unrecognizable means "ask again." */
  uint8_t tampered[YAWT_Q_MAX_PKT_SIZE];
  memcpy(tampered, token, token_len);
  tampered[token_len - 1] ^= 0x01;   /* flip a ciphertext/tag byte */
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_OTHER,
                        YAWT_q_retry_token_open(tampered, token_len, &peer, &in.scid, 0, NULL));

  /* Right token, different source address: the AEAD opens (we minted it) but the
   * address bind fails -> INVALID. This is the token-replay-the-victim case. */
  YAWT_Q_PeerAddr_t other_addr = ipv4("203.0.113.10", 40000);
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_retry_token_open(token, token_len, &other_addr, &in.scid, 0, NULL));

  /* Same IP, different port also fails the bind. */
  YAWT_Q_PeerAddr_t other_port = ipv4("203.0.113.9", 40001);
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_retry_token_open(token, token_len, &other_port, &in.scid, 0, NULL));
  free(peer.addr); free(other_addr.addr); free(other_port.addr);
}

/* A token whose advertised SCID equals the original DCID is one the client is
 * told to discard (§17.2.5.1), so opening it must reject — it could never
 * establish a connection. */
static void test_retry_token_scid_equals_odcid_rejected(void) {
  YAWT_Q_RetryToken_t in;
  memset(&in, 0, sizeof(in));
  in.scid.len = 8; in.odcid.len = 8;
  memset(in.scid.id, 0x5A, 8);
  memcpy(in.odcid.id, in.scid.id, 8);   /* equal */
  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.11", 50000);
  uint8_t token[YAWT_Q_MAX_PKT_SIZE];
  size_t token_len = sizeof(token);
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_retry_token_seal(&in, &peer, token, &token_len));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_retry_token_open(token, token_len, &peer, &in.scid, 0, NULL));
  free(peer.addr);
}

/* The token is valid and arrives from the bound address, but the Initial carrying
 * it is addressed to a CID other than the one the token advertises. §17.2.5.3
 * requires the retried Initial to use the Retry's SCID as its DCID, so this is not
 * the attempt the token was minted for: INVALID, and no connection may be built. */
static void test_retry_token_dcid_mismatch_rejected(void) {
  YAWT_Q_RetryToken_t in;
  memset(&in, 0, sizeof(in));
  in.scid.len = 20;
  memset(in.scid.id, 0x77, 20);
  in.odcid.len = 8;
  memset(in.odcid.id, 0x22, 8);

  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.40", 42000);
  uint8_t token[YAWT_Q_MAX_PKT_SIZE];
  size_t token_len = sizeof(token);
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_retry_token_seal(&in, &peer, token, &token_len));

  /* Matching DCID opens, so the cases below isolate the address check. */
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_VALID,
                        YAWT_q_retry_token_open(token, token_len, &peer, &in.scid, 0, NULL));

  /* Same length, different bytes. */
  YAWT_Q_Cid_t other = in.scid;
  other.id[0] ^= 0xff;
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_retry_token_open(token, token_len, &peer, &other, 0, NULL));

  /* A prefix of the right CID: length must match, not merely overlap. */
  YAWT_Q_Cid_t short_cid = in.scid;
  short_cid.len = 19;
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_retry_token_open(token, token_len, &peer, &short_cid, 0, NULL));

  /* No DCID at all fails closed. */
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_retry_token_open(token, token_len, &peer, NULL, 0, NULL));
  free(peer.addr);
}

static void test_retry_key_lazy_and_stable(void) {
  const uint8_t *k1 = YAWT_q_retry_key();
  const uint8_t *k2 = YAWT_q_retry_key();
  TEST_ASSERT_NOT_NULL(k1);
  TEST_ASSERT_TRUE(k1 == k2);                 /* drawn once, not per call */
  int all_zero = 1;
  for (int i = 0; i < 16; i++) if (k1[i]) { all_zero = 0; break; }
  TEST_ASSERT_FALSE(all_zero);                /* never returns the zero sentinel */
}

/* ------------------------------------------------------------------ */
/* con_rx boundary: what the server endpoint actually does on first flight */
/* ------------------------------------------------------------------ */

/* Captures EVT_TX so a test can assert the Retry went out and inspect its bytes. */
static uint8_t g_tx[YAWT_Q_MAX_PKT_SIZE];
static size_t  g_tx_len;
static int     g_tx_count;
static const YAWT_Q_PeerAddr_t *g_tx_peer;

static void _capture_tx(YAWT_Q_Context_t *con, YAWT_Q_EventType_t evt, YAWT_Q_EventParam_t param) {
  (void)con;
  if (evt != YAWT_Q_EVT_TX) return;
  g_tx_count++;
  if (param.P_EVT_TX.len <= sizeof(g_tx)) {
    memcpy(g_tx, param.P_EVT_TX.buf, param.P_EVT_TX.len);
    g_tx_len = param.P_EVT_TX.len;
    g_tx_peer = param.P_EVT_TX.peer;
  }
}

/* Build a datagram-sized (§14.1: >= 1200 bytes) Initial carrying `token`. The
 * ciphertext is inert: the token decision happens during header parse, before
 * any decrypt, and PADDING fills the rest. Lengths use real varints — a 107-byte
 * token does not fit a 1-byte varint. */
static size_t _craft_initial(uint8_t *buf, size_t cap,
                             const YAWT_Q_Cid_t *dcid, const YAWT_Q_Cid_t *scid,
                             const uint8_t *token, size_t token_len) {
  size_t c = 0;
  uint64_t n;
  buf[c++] = 0xC0 | (0x00 << 4) | 0x03;   /* long, fixed, Initial, pn len 4 */
  buf[c++] = 0; buf[c++] = 0; buf[c++] = 0; buf[c++] = 1;   /* version 1 */
  buf[c++] = dcid->len; memcpy(buf + c, dcid->id, dcid->len); c += dcid->len;
  buf[c++] = scid->len; memcpy(buf + c, scid->id, scid->len); c += scid->len;
  YAWT_q_varint_encode(token_len, buf + c, cap - c, &n); c += n;   /* token length */
  if (token_len) { memcpy(buf + c, token, token_len); c += token_len; }

  /* Length covers pn(4) + 1 byte body + AEAD tag(16). */
  size_t body = 4 + 1 + 16;
  YAWT_q_varint_encode(body, buf + c, cap - c, &n); c += n;
  buf[c++] = 0; buf[c++] = 0; buf[c++] = 0; buf[c++] = 0;   /* pn 0 */
  buf[c++] = 0x00;                                          /* PADDING frame */
  c += 16;                                                   /* AEAD tag space */
  while (c < 1200 && c < cap) buf[c++] = 0x00;               /* pad to §14.1 minimum */
  return c;
}

static void test_con_rx_retries_tokenless_initial(void) {
  YAWT_Q_Context_t *listener = YAWT_q_con_listen();
  TEST_ASSERT_NOT_NULL(listener);

  YAWT_Q_Cid_t dcid = { .len = 8 };
  for (int i = 0; i < 8; i++) dcid.id[i] = (uint8_t)(0x90 + i);
  YAWT_Q_Cid_t scid = { .len = 8 };
  for (int i = 0; i < 8; i++) scid.id[i] = (uint8_t)(0x30 + i);

  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  size_t len = _craft_initial(dgram, sizeof(dgram), &dcid, &scid, NULL, 0);

  g_tx_count = 0; g_tx_len = 0;
  YAWT_q_con_set_event_handler(_capture_tx);
  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.50", 61000);
  YAWT_q_con_rx(dgram, len, NULL, &peer, 1.0, listener);
  YAWT_q_con_set_event_handler(NULL);
  free(peer.addr);

  /* Exactly one packet out: the Retry. No connection was created. */
  TEST_ASSERT_EQUAL_INT(1, g_tx_count);
  TEST_ASSERT_TRUE(g_tx_len >= 16);
  TEST_ASSERT_EQUAL_UINT8(0xF0, g_tx[0] & 0xF0);   /* long header, Retry type */

  /* Retry SCID (what the client adopts as its DCID) must differ from the odcid,
   * else the client is required to discard it (§17.2.5.1). Parse scid back out. */
  size_t off = 1 + 4;
  uint8_t rdlen = g_tx[off]; off += 1 + rdlen;      /* skip DCID (= client SCID) */
  uint8_t rslen = g_tx[off]; off += 1;
  TEST_ASSERT_EQUAL_UINT8(20, rslen);
  int same_as_odcid = (rslen == dcid.len) && (memcmp(dcid.id, g_tx + off, rslen) == 0);
  TEST_ASSERT_FALSE(same_as_odcid);

  /* The Retry is addressed back to the peer that sent the Initial. */
  TEST_ASSERT_NOT_NULL(g_tx_peer);
  TEST_ASSERT_EQUAL_INT((int)sizeof(struct sockaddr_in), (int)g_tx_peer->len);
  YAWT_q_con_free(&listener);
}

static void test_con_rx_invalid_token_gets_no_retry(void) {
  YAWT_Q_Context_t *listener = YAWT_q_con_listen();
  TEST_ASSERT_NOT_NULL(listener);

  YAWT_Q_Cid_t odcid = { .len = 8 };
  for (int i = 0; i < 8; i++) odcid.id[i] = (uint8_t)(0xC0 + i);
  YAWT_Q_Cid_t rscid = { .len = 20 };
  for (int i = 0; i < 20; i++) rscid.id[i] = (uint8_t)(0xD0 + i);

  YAWT_Q_RetryToken_t tok;
  memset(&tok, 0, sizeof(tok));
  tok.odcid = odcid; tok.scid = rscid;

  YAWT_Q_PeerAddr_t real_peer = ipv4("203.0.113.52", 61002);
  uint8_t token[YAWT_Q_MAX_PKT_SIZE];
  size_t token_len = sizeof(token);
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_retry_token_seal(&tok, &real_peer, token, &token_len));
  free(real_peer.addr);

  /* Present it from a different address: our token, failed bind -> INVALID. */
  YAWT_Q_PeerAddr_t spoof = ipv4("203.0.113.99", 61003);
  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  size_t len = _craft_initial(dgram, sizeof(dgram), &rscid, &odcid, token, token_len);

  /* An empty server credential is enough: the INVALID_TOKEN close is an Initial
   * packet (keys derive from the DCID, no TLS needed), so the stateless-close
   * path runs and actually emits. NULL cred would skip it. */
  YAWT_Q_Crypto_Cred_t *cred = YAWT_q_crypto_cred_new(NULL, NULL, NULL);

  g_tx_count = 0;
  YAWT_q_con_set_event_handler(_capture_tx);
  YAWT_q_con_rx(dgram, len, cred, &spoof, 1.0, listener);
  YAWT_q_con_set_event_handler(NULL);
  free(spoof.addr);

  /* The client already spent its one Retry, so a second Retry would be dropped —
   * the server must NOT emit one. It closes instead, and that close is an
   * Initial (0xC_ long type), not a Retry (0xF_). */
  TEST_ASSERT_EQUAL_INT(1, g_tx_count);
  TEST_ASSERT_EQUAL_UINT8(0xC0, g_tx[0] & 0xF0);

  /* No connection was created for the rejected token. */
  TEST_ASSERT_NULL(YAWT_q_con_find_by_cid(&rscid, listener));
  YAWT_q_crypto_cred_free(&cred);
  YAWT_q_con_free(&listener);
}

void test_retry_register(void) {
  gnutls_global_init();
  RUN_TEST(test_retry_integrity_rfc_vector);
  RUN_TEST(test_retry_build_verifies_and_advertises_scid);
  RUN_TEST(test_retry_token_roundtrip);
  RUN_TEST(test_retry_token_other_and_invalid);
  RUN_TEST(test_retry_token_scid_equals_odcid_rejected);
  RUN_TEST(test_retry_token_dcid_mismatch_rejected);
  RUN_TEST(test_retry_key_lazy_and_stable);
  RUN_TEST(test_con_rx_retries_tokenless_initial);
  RUN_TEST(test_con_rx_invalid_token_gets_no_retry);
}

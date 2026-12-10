#include "unity.h"
#include "quic.h"
#include "quic_connection.h"
#include "crypt.h"
#include "quic_view.h"
#include "test_retry.h"
#include <string.h>
#include <stdlib.h>
#include <math.h>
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

static TestConView _view(const YAWT_Q_Context_t *con) {
  TestConView view;
  test_con_view(con, &view);
  return view;
}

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

  TEST_ASSERT_EQUAL_INT(1, YAWT_q_crypto_retry_integrity_ok(&odcid, pkt, pkt_len));

  /* A single flipped bit in the token must break the tag — proof the check is
   * real, not a stub, and that a corrupted Retry is discarded (§17.2.5.2). */
  pkt[15] ^= 0x01;
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_retry_integrity_ok(&odcid, pkt, pkt_len));
  pkt[15] ^= 0x01;

  /* Wrong ODCID (a different first-Initial DCID) must also fail: the tag binds
   * the Retry to the Initial it answers, so only an observer of that Initial —
   * not a spoofing attacker — can mint it. */
  YAWT_Q_Cid_t wrong = odcid;
  wrong.id[0] ^= 0xff;
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_retry_integrity_ok(&wrong, pkt, pkt_len));
}

/* Encode a Retry the way the server does: fill a packet and let encode compute
 * the integrity tag from odcid. Copies out of the encoder's static buffer. */
static int _encode_retry(uint8_t *buf, size_t cap,
                         const YAWT_Q_Cid_t *odcid, uint32_t version,
                         const YAWT_Q_Cid_t *dcid, const YAWT_Q_Cid_t *scid,
                         const uint8_t *token, size_t token_len) {
  YAWT_Q_Packet_t pkt;
  memset(&pkt, 0, sizeof(pkt));
  pkt.type = YAWT_Q_PKT_TYPE_RETRY;
  pkt.version = version;
  pkt.dest_cid = *dcid;
  pkt.src_cid = *scid;
  pkt.extra.retry.odcid = *odcid;
  pkt.extra.retry.token = (uint8_t *)token;
  pkt.extra.retry.token_len = token_len;
  const uint8_t *wire = NULL;
  int n = YAWT_q_encode_packet(&pkt, NULL, &wire);
  if (n <= 0 || !wire || (size_t)n > cap) return -1;
  memcpy(buf, wire, (size_t)n);
  return n;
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
  int n = _encode_retry(buf, sizeof(buf), &odcid, 0x00000001, &dcid, &scid,
                        token, sizeof(token));
  TEST_ASSERT_TRUE(n > 0);

  /* Self-verifies under the fixed Retry key. */
  TEST_ASSERT_EQUAL_INT(1, YAWT_q_crypto_retry_integrity_ok(&odcid, buf, (size_t)n));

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
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_retry_token_seal(&in, peer.addr, peer.len, 0, token, &token_len));

  /* Type byte sits in the clear and marks this as our Retry token (§8.1.1). */
  TEST_ASSERT_EQUAL_UINT8(0x01, token[0]);

  YAWT_Q_RetryToken_t out;
  YAWT_Q_RetryToken_Result_t r = YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &in.scid, 0, &out);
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
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_retry_token_seal(&in, peer.addr, peer.len, 0, token, &token_len));

  /* Empty token -> caller mints a fresh Retry. */
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_EMPTY,
                        YAWT_q_crypto_retry_token_open(NULL, 0, peer.addr, peer.len, &in.scid, 0, NULL));

  /* A token that is not our Retry type (a future NEW_TOKEN, or garbage) is
   * classified OTHER: the client has not seen a Retry yet, so Retry again rather
   * than INVALID_TOKEN (§8.1.3). */
  uint8_t other[40];
  memset(other, 0x02, sizeof(other));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_OTHER,
                        YAWT_q_crypto_retry_token_open(other, sizeof(other), peer.addr, peer.len, &in.scid, 0, NULL));

  /* Tampered ciphertext fails the AEAD, so we cannot prove it is ours -> OTHER,
   * NOT INVALID. INVALID means "the client spent its Retry on a bad token";
   * unrecognizable means "ask again." */
  uint8_t tampered[YAWT_Q_MAX_PKT_SIZE];
  memcpy(tampered, token, token_len);
  tampered[token_len - 1] ^= 0x01;   /* flip a ciphertext/tag byte */
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_OTHER,
                        YAWT_q_crypto_retry_token_open(tampered, token_len, peer.addr, peer.len, &in.scid, 0, NULL));

  /* Right token, different source address: the AEAD opens (we minted it) but the
   * address bind fails -> INVALID. This is the token-replay-the-victim case. */
  YAWT_Q_PeerAddr_t other_addr = ipv4("203.0.113.10", 40000);
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, other_addr.addr, other_addr.len, &in.scid, 0, NULL));

  /* Same IP, different port also fails the bind. */
  YAWT_Q_PeerAddr_t other_port = ipv4("203.0.113.9", 40001);
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, other_port.addr, other_port.len, &in.scid, 0, NULL));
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
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_retry_token_seal(&in, peer.addr, peer.len, 0, token, &token_len));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &in.scid, 0, NULL));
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
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_retry_token_seal(&in, peer.addr, peer.len, 0, token, &token_len));

  /* Matching DCID opens, so the cases below isolate the address check. */
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_VALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &in.scid, 0, NULL));

  /* Same length, different bytes. */
  YAWT_Q_Cid_t other = in.scid;
  other.id[0] ^= 0xff;
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &other, 0, NULL));

  /* A prefix of the right CID: length must match, not merely overlap. */
  YAWT_Q_Cid_t short_cid = in.scid;
  short_cid.len = 19;
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &short_cid, 0, NULL));

  /* No DCID at all fails closed. */
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, NULL, 0, NULL));
  free(peer.addr);
}

/* Expiry compares the caller's now, not the wall clock. The checks are strict
 * greater-than, so exactly TTL and exactly skew still open. */
static void test_retry_token_expiry_uses_caller_now(void) {
  YAWT_Q_RetryToken_t in;
  memset(&in, 0, sizeof(in));
  in.scid.len = 20;
  memset(in.scid.id, 0x41, 20);
  in.odcid.len = 8;
  memset(in.odcid.id, 0x42, 8);

  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.41", 41000);
  uint8_t token[YAWT_Q_MAX_PKT_SIZE];
  size_t token_len = sizeof(token);
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_retry_token_seal(&in, peer.addr, peer.len, 1000.0, token, &token_len));

  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_VALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &in.scid, 1000.0, NULL));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_VALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &in.scid, 1010.0, NULL));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &in.scid, 1011.0, NULL));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_VALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &in.scid, 995.0, NULL));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &in.scid, 994.0, NULL));

  /* A NaN comparison never fires, so it must not mint and must not open. */
  TEST_ASSERT_TRUE(YAWT_q_crypto_retry_token_seal(&in, peer.addr, peer.len, NAN, token, &token_len) < 0);
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &in.scid, NAN, NULL));
  free(peer.addr);
}

/* ------------------------------------------------------------------ */
/* con_rx boundary: what the server endpoint actually does on first flight */
/* ------------------------------------------------------------------ */

/* Captures EVT_TX so a test can assert the Retry went out and inspect its bytes. */
static uint8_t g_tx[YAWT_Q_MAX_PKT_SIZE];
static size_t  g_tx_len;
static int     g_tx_count;
static const YAWT_Q_PeerAddr_t *g_tx_peer;
static YAWT_Q_Context_t *g_tx_con;
static void *g_tx_ep_ud;

static void _capture_tx(YAWT_Q_Context_t *con, YAWT_Q_EventType_t evt, YAWT_Q_EventParam_t param) {
  if (evt != YAWT_Q_EVT_TX) return;
  g_tx_count++;
  g_tx_con = con;
  g_tx_ep_ud = param.P_EVT_TX.endpoint_user_data;
  if (param.P_EVT_TX.len <= sizeof(g_tx)) {
    memcpy(g_tx, param.P_EVT_TX.buf, param.P_EVT_TX.len);
    g_tx_len = param.P_EVT_TX.len;
    g_tx_peer = param.P_EVT_TX.peer;
  }
}

/* Initiate a client connection and capture its context from the synchronous
 * initial EVT_TX so unit tests can craft matching peer packets. */
static YAWT_Q_Context_t *_connect_client(const YAWT_Q_Endpoint_t *ep, double now) {
  YAWT_Q_Con_Create_Info_t info;
  memset(&info, 0, sizeof(info));
  g_tx_con = NULL;
  YAWT_q_con_set_event_handler(_capture_tx);
  TEST_ASSERT_EQUAL_INT(YAWT_Q_OK, YAWT_q_con_connect(ep, &info, now));
  YAWT_q_con_set_event_handler(NULL);
  TEST_ASSERT_NOT_NULL(g_tx_con);
  return g_tx_con;
}

/* One Initial, not padded. Several of these fit in one datagram. Ciphertext is
 * inert: the stateless Retry / INVALID_TOKEN decision is made from the header. */
static size_t _bare_initial(uint8_t *buf, size_t cap,
                            const YAWT_Q_Cid_t *dcid, const YAWT_Q_Cid_t *scid,
                            const uint8_t *token, size_t token_len) {
  size_t c = 0;
  uint64_t n;
  if (cap < 32) return 0;
  buf[c++] = 0xC0 | 0x03;   /* long, fixed, Initial, pn len 4 */
  buf[c++] = 0; buf[c++] = 0; buf[c++] = 0; buf[c++] = 1;
  if (c + 1 + dcid->len + 1 + scid->len >= cap) return 0;
  buf[c++] = dcid->len;
  memcpy(buf + c, dcid->id, dcid->len); c += dcid->len;
  buf[c++] = scid->len;
  memcpy(buf + c, scid->id, scid->len); c += scid->len;
  if (YAWT_q_varint_encode(token_len, buf + c, cap - c, &n) != YAWT_Q_OK) return 0;
  c += n;
  if (token_len) {
    if (c + token_len >= cap) return 0;
    memcpy(buf + c, token, token_len); c += token_len;
  }
  size_t body = 4 + 1 + 16;
  if (YAWT_q_varint_encode(body, buf + c, cap - c, &n) != YAWT_Q_OK) return 0;
  c += n;
  if (c + body > cap) return 0;
  buf[c++] = 0; buf[c++] = 0; buf[c++] = 0; buf[c++] = 0;
  buf[c++] = 0x00;
  c += 16;
  return c;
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

/* ep and peer_addr are required: Retry binds the token to peer_addr, and EVT_TX
 * hands peer_addr and ep->user_data to the app. A missing endpoint, address, or
 * payload is a caller error, not a datagram to answer. */
static void test_con_rx_rejects_missing_endpoint_and_peer(void) {
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_SERVER };
  YAWT_Q_Endpoint_t bad_ep = { .role = (YAWT_Q_Con_Role_t)99 };

  YAWT_Q_Cid_t dcid = { .len = 8 };
  for (int i = 0; i < 8; i++) dcid.id[i] = (uint8_t)(0xA0 + i);
  YAWT_Q_Cid_t scid = { .len = 8 };
  for (int i = 0; i < 8; i++) scid.id[i] = (uint8_t)(0xB0 + i);

  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  size_t len = _craft_initial(dgram, sizeof(dgram), &dcid, &scid, NULL, 0);
  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.80", 63000);
  YAWT_Q_PeerAddr_t empty_addr = { .addr = NULL, .len = sizeof(struct sockaddr_in) };
  YAWT_Q_PeerAddr_t empty_len = { .addr = peer.addr, .len = 0 };

  g_tx_count = 0;
  YAWT_q_con_set_event_handler(_capture_tx);
  TEST_ASSERT_EQUAL_INT(YAWT_Q_ERR_INVALID_PARAM,
                        YAWT_q_con_rx(NULL, dgram, len, &peer, 1.0));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_ERR_INVALID_PARAM,
                        YAWT_q_con_rx(&bad_ep, dgram, len, &peer, 1.0));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_ERR_INVALID_PARAM,
                        YAWT_q_con_rx(&ep, dgram, len, NULL, 1.0));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_ERR_INVALID_PARAM,
                        YAWT_q_con_rx(&ep, dgram, len, &empty_addr, 1.0));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_ERR_INVALID_PARAM,
                        YAWT_q_con_rx(&ep, dgram, len, &empty_len, 1.0));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_ERR_INVALID_PARAM,
                        YAWT_q_con_rx(&ep, NULL, len, &peer, 1.0));
  TEST_ASSERT_EQUAL_INT(0, g_tx_count);
  TEST_ASSERT_NULL(YAWT_q_con_find_by_cid(&dcid));

  YAWT_Q_Con_Create_Info_t info;
  memset(&info, 0, sizeof(info));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_ERR_INVALID_PARAM,
                        YAWT_q_con_connect(NULL, &info, 1.0));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_ERR_INVALID_PARAM,
                        YAWT_q_con_connect(&ep, &info, 1.0));

  YAWT_q_con_set_event_handler(NULL);
  free(peer.addr);
}

static void test_con_rx_retries_tokenless_initial(void) {
  int ep_tag = 42;
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_SERVER, .user_data = &ep_tag };

  YAWT_Q_Cid_t dcid = { .len = 8 };
  for (int i = 0; i < 8; i++) dcid.id[i] = (uint8_t)(0x90 + i);
  YAWT_Q_Cid_t scid = { .len = 8 };
  for (int i = 0; i < 8; i++) scid.id[i] = (uint8_t)(0x30 + i);

  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  size_t len = _craft_initial(dgram, sizeof(dgram), &dcid, &scid, NULL, 0);

  g_tx_count = 0; g_tx_len = 0; g_tx_con = (YAWT_Q_Context_t *)&ep_tag; g_tx_ep_ud = NULL;
  YAWT_q_con_set_event_handler(_capture_tx);
  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.50", 61000);
  YAWT_q_con_rx(&ep, dgram, len, &peer, 1.0);
  YAWT_q_con_set_event_handler(NULL);
  free(peer.addr);

  /* Exactly one packet out: the Retry. No connection was created; stateless TX
   * passes con == NULL and echoes ep->user_data. */
  TEST_ASSERT_EQUAL_INT(1, g_tx_count);
  TEST_ASSERT_NULL(g_tx_con);
  TEST_ASSERT_EQUAL_PTR(&ep_tag, g_tx_ep_ud);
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
}

static void test_con_rx_invalid_token_gets_no_retry(void) {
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
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_retry_token_seal(&tok, real_peer.addr, real_peer.len, 1.0, token, &token_len));
  free(real_peer.addr);

  /* Present it from a different address: our token, failed bind -> one
   * INVALID_TOKEN Initial. Not a second Retry, not a 1200-byte pad (the close
   * is not ack-eliciting), and no connection. */
  YAWT_Q_PeerAddr_t spoof = ipv4("203.0.113.99", 61003);
  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  size_t len = _craft_initial(dgram, sizeof(dgram), &rscid, &odcid, token, token_len);
  YAWT_Q_Crypto_Cred_t *cred = YAWT_q_crypto_cred_new(NULL, NULL, NULL);
  TEST_ASSERT_NOT_NULL(cred);
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_SERVER, .cred = cred };

  g_tx_count = 0;
  YAWT_q_con_set_event_handler(_capture_tx);
  YAWT_q_con_rx(&ep, dgram, len, &spoof, 1.0);
  YAWT_q_con_set_event_handler(NULL);
  free(spoof.addr);

  TEST_ASSERT_EQUAL_INT(1, g_tx_count);
  TEST_ASSERT_EQUAL_UINT8(0xC0, g_tx[0] & 0xF0);
  TEST_ASSERT_TRUE(g_tx_len >= 21);
  TEST_ASSERT_TRUE(g_tx_len < 1200);
  TEST_ASSERT_NULL(YAWT_q_con_find_by_cid(&rscid));
  YAWT_q_crypto_cred_free(&cred);
}

/* ------------------------------------------------------------------ */
/* Client: second DCID change after Retry (§7.2, §17.2.5.3)          */
/* ------------------------------------------------------------------ */

static YAWT_Q_Cid_t _pattern_cid(uint8_t b) {
  YAWT_Q_Cid_t c;
  c.len = YAWT_Q_CID_LEN;
  memset(c.id, b, YAWT_Q_CID_LEN);
  return c;
}

static int _cid_eq(const YAWT_Q_Cid_t *a, const YAWT_Q_Cid_t *b) {
  return a->len == b->len && (a->len == 0 || memcmp(a->id, b->id, a->len) == 0);
}

/* An Initial the peer can unprotect. Keys derive from dcid_for_keys — the
 * Destination Connection ID the receiving con uses — not from this packet's
 * own DCID, and the role picks the AEAD key direction: a ROLE_SERVER helper
 * encrypts with server keys for a client con to read; ROLE_CLIENT encrypts
 * with client keys for a server con to read. encode_packet pads an Initial to
 * 1200, which con_rx requires. */
static int _server_initial(uint8_t *out, size_t cap,
                           YAWT_Q_Con_Role_t role,
                           const YAWT_Q_Cid_t *dest, const YAWT_Q_Cid_t *src,
                           const YAWT_Q_Cid_t *dcid_for_keys,
                           const uint8_t *payload, size_t payload_len,
                           const uint8_t *token, size_t token_len,
                           uint64_t pn) {
  YAWT_Q_Crypto_Cred_t *cred = YAWT_q_crypto_cred_new(NULL, NULL, NULL);
  if (!cred) return -1;
  YAWT_Q_FlowControl_t fc;
  memset(&fc, 0, sizeof(fc));
  YAWT_Q_Crypto_t *crypto = YAWT_q_crypto_init(role, cred,
                                               dcid_for_keys, dcid_for_keys,
                                               &fc, &fc, NULL);
  if (!crypto) { YAWT_q_crypto_cred_free(&cred); return -1; }
  if (YAWT_q_crypto_derive_initial_keys(crypto, dcid_for_keys) < 0) {
    YAWT_q_crypto_free(crypto);
    YAWT_q_crypto_cred_free(&cred);
    return -1;
  }

  YAWT_Q_Packet_t pkt;
  memset(&pkt, 0, sizeof(pkt));
  pkt.type = YAWT_Q_PKT_TYPE_INITIAL;
  pkt.version = 1;
  pkt.dest_cid = *dest;
  pkt.src_cid = *src;
  pkt.packet_num = pn;
  pkt.packet_number_length = 4;
  pkt.payload = (uint8_t *)payload;
  pkt.payload_len = payload_len;
  pkt.extra.initial.token = (uint8_t *)token;
  pkt.extra.initial.token_len = token_len;

  const uint8_t *wire = NULL;
  int n = YAWT_q_encode_packet(&pkt, crypto, &wire);
  if (n > 0 && (size_t)n <= cap) memcpy(out, wire, (size_t)n);
  else n = -1;
  YAWT_q_crypto_free(crypto);
  YAWT_q_crypto_cred_free(&cred);
  return n;
}

/* Figure 8: Retry SCID (S2) is only the destination until the server's first
 * Initial names its own (S3). Adopting S3 must not re-derive Initial keys and
 * must not change our Source Connection ID. A forged Initial must not adopt,
 * and a later Initial with a fourth SCID must be discarded rather than adopted. */
static void test_client_adopts_server_initial_scid_after_retry(void) {
  YAWT_Q_Crypto_Cred_t *cred = YAWT_q_crypto_cred_new(NULL, NULL, NULL);
  TEST_ASSERT_NOT_NULL(cred);
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_CLIENT, .cred = cred };
  YAWT_Q_Context_t *con = _connect_client(&ep, 1.0);

  TestConView view = _view(con);
  YAWT_Q_Cid_t ours = view.local_cid;
  YAWT_Q_Cid_t odcid = view.original_dcid;
  YAWT_Q_Cid_t s2 = _pattern_cid(0x22);
  YAWT_Q_Cid_t s3 = _pattern_cid(0x33);
  YAWT_Q_Cid_t s4 = _pattern_cid(0x44);
  YAWT_Q_Cid_t wild = _pattern_cid(0x99);
  TEST_ASSERT_FALSE(_cid_eq(&s2, &odcid));
  TEST_ASSERT_FALSE(_cid_eq(&s2, &ours));

  uint8_t token[4] = { 0x01, 0x02, 0x03, 0x04 };
  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  int n = _encode_retry(dgram, sizeof(dgram), &odcid, 1, &ours, &s2,
                        token, sizeof(token));
  TEST_ASSERT_TRUE(n > 21);

  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.60", 62000);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 1.0);
  view = _view(con);
  TEST_ASSERT_TRUE(_cid_eq(&view.peer_cid, &s2));
  TEST_ASSERT_TRUE(_cid_eq(&view.local_cid, &ours));

  /* Unprotected Initial, addressed to us, carrying a wild SCID. Parse succeeds,
   * unprotect does not, so the adopt — which sits after unprotect — must not run. */
  size_t forged = _craft_initial(dgram, sizeof(dgram), &ours, &wild, NULL, 0);
  YAWT_q_con_rx(&ep, dgram, forged, &peer, 1.5);
  view = _view(con);
  TEST_ASSERT_TRUE(_cid_eq(&view.peer_cid, &s2));
  TEST_ASSERT_TRUE(view.last_rx == 1.0);

  uint8_t pad = 0x00;
  n = _server_initial(dgram, sizeof(dgram), YAWT_Q_ROLE_SERVER, &ours, &s3, &s2, &pad, 1, NULL, 0, 0);
  TEST_ASSERT_TRUE(n >= 1200);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 2.0);
  view = _view(con);
  TEST_ASSERT_TRUE(_cid_eq(&view.peer_cid, &s3));
  TEST_ASSERT_TRUE(_cid_eq(&view.local_cid, &ours));
  TEST_ASSERT_TRUE(view.last_rx == 2.0);

  /* A later Initial with a fourth SCID, protected under the same Retry-DCID keys
   * so it would unprotect. Discarded on the cleartext SCID before unprotect:
   * CONNECTION_CLOSE is not processed, and the idle timer is not refreshed. */
  uint8_t close_frame[4] = { 0x1c, 0x00, 0x00, 0x00 };
  n = _server_initial(dgram, sizeof(dgram), YAWT_Q_ROLE_SERVER, &ours, &s4, &s2, close_frame, sizeof(close_frame), NULL, 0, 1);
  TEST_ASSERT_TRUE(n >= 1200);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 9.0);
  view = _view(con);
  TEST_ASSERT_TRUE(_cid_eq(&view.peer_cid, &s3));
  TEST_ASSERT_TRUE(_cid_eq(&view.local_cid, &ours));
  TEST_ASSERT_TRUE(view.last_rx == 2.0);
  TEST_ASSERT_EQUAL_INT(0, view.state_flags & YAWT_Q_STATE_PEER_CLOSE_DRAINING);

  free(peer.addr);
  YAWT_q_con_free(&con);
  YAWT_q_crypto_cred_free(&cred);
  YAWT_q_con_set_event_handler(NULL);
}

/* §7.3 permits a zero-length CID, and §7.2 says that SCID becomes the DCID we
 * send to. The first Initial's SCID is recorded and adopted regardless of
 * length. A later Initial with a different SCID is discarded (§7.2), not
 * adopted, and does not close the connection. */
static void test_client_records_zero_length_server_initial_scid(void) {
  YAWT_Q_Crypto_Cred_t *cred = YAWT_q_crypto_cred_new(NULL, NULL, NULL);
  TEST_ASSERT_NOT_NULL(cred);
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_CLIENT, .cred = cred };
  YAWT_Q_Context_t *con = _connect_client(&ep, 1.0);

  TestConView view = _view(con);
  YAWT_Q_Cid_t ours = view.local_cid;
  YAWT_Q_Cid_t odcid = view.original_dcid;
  YAWT_Q_Cid_t s2 = _pattern_cid(0x22);
  YAWT_Q_Cid_t zero = { .len = 0 };
  YAWT_Q_Cid_t s4 = _pattern_cid(0x44);

  uint8_t token[4] = { 0x01, 0x02, 0x03, 0x04 };
  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  int n = _encode_retry(dgram, sizeof(dgram), &odcid, 1, &ours, &s2,
                        token, sizeof(token));
  TEST_ASSERT_TRUE(n > 21);

  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.61", 62001);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 1.0);
  view = _view(con);
  TEST_ASSERT_TRUE(_cid_eq(&view.peer_cid, &s2));

  /* A server Initial with a zero-length SCID, protected under the Retry keys. */
  uint8_t pad = 0x00;
  n = _server_initial(dgram, sizeof(dgram), YAWT_Q_ROLE_SERVER, &ours, &zero, &s2, &pad, 1, NULL, 0, 0);
  TEST_ASSERT_TRUE(n >= 1200);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 2.0);
  /* Adopted: subsequent packets to this server carry a zero-length DCID. */
  view = _view(con);
  TEST_ASSERT_EQUAL_UINT8(0, view.peer_cid.len);
  TEST_ASSERT_TRUE(view.peer_initial_scid_seen);

  /* §7.2: the zero-length first SCID is recorded, so an Initial carrying a
   * different SCID is discarded rather than adopted, and does not close. */
  uint8_t close_frame[4] = { 0x1c, 0x00, 0x00, 0x00 };
  n = _server_initial(dgram, sizeof(dgram), YAWT_Q_ROLE_SERVER, &ours, &s4, &s2, close_frame, sizeof(close_frame), NULL, 0, 1);
  TEST_ASSERT_TRUE(n >= 1200);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 9.0);
  view = _view(con);
  TEST_ASSERT_EQUAL_UINT8(0, view.peer_cid.len);
  TEST_ASSERT_TRUE(view.last_rx == 2.0);
  TEST_ASSERT_EQUAL_INT(0, view.state_flags & YAWT_Q_STATE_PEER_CLOSE_DRAINING);

  free(peer.addr);
  YAWT_q_con_free(&con);
  YAWT_q_crypto_cred_free(&cred);
  YAWT_q_con_set_event_handler(NULL);
}

/* §17.2.5.2: a Retry arriving after the client processed a server Initial must
 * be discarded even if no Retry was accepted yet — otherwise an on-path
 * attacker could redirect the Destination Connection ID mid-handshake. The
 * recorded peer Initial SCID is the "server Initial processed" marker. */
static void test_client_discards_retry_after_server_initial(void) {
  YAWT_Q_Crypto_Cred_t *cred = YAWT_q_crypto_cred_new(NULL, NULL, NULL);
  TEST_ASSERT_NOT_NULL(cred);
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_CLIENT, .cred = cred };
  YAWT_Q_Context_t *con = _connect_client(&ep, 1.0);

  TestConView view = _view(con);
  YAWT_Q_Cid_t ours = view.local_cid;
  YAWT_Q_Cid_t odcid = view.original_dcid;
  YAWT_Q_Cid_t s3 = _pattern_cid(0x33);
  YAWT_Q_Cid_t s5 = _pattern_cid(0x55);

  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.62", 62002);

  /* No Retry involved: the client's Initial keys come from its own DCID, and
   * a decodable server Initial names S3. */
  uint8_t pad = 0x00;
  int n = _server_initial(dgram, sizeof(dgram), YAWT_Q_ROLE_SERVER, &ours, &s3, &odcid, &pad, 1, NULL, 0, 0);
  TEST_ASSERT_TRUE(n >= 1200);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 1.0);
  view = _view(con);
  TEST_ASSERT_TRUE(_cid_eq(&view.peer_cid, &s3));
  TEST_ASSERT_FALSE(view.retry_token_present);

  /* A well-formed Retry from an attacker: valid integrity, no Retry spent yet.
   * Before the fix this was accepted and redirected the peer CID to S5. */
  uint8_t token[4] = { 0x01, 0x02, 0x03, 0x04 };
  n = _encode_retry(dgram, sizeof(dgram), &odcid, 1, &ours, &s5, token, sizeof(token));
  TEST_ASSERT_TRUE(n > 21);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 2.0);
  view = _view(con);
  TEST_ASSERT_FALSE(view.retry_token_present);
  TEST_ASSERT_TRUE(_cid_eq(&view.peer_cid, &s3));

  free(peer.addr);
  YAWT_q_con_free(&con);
  YAWT_q_crypto_cred_free(&cred);
  YAWT_q_con_set_event_handler(NULL);
}

/* §7.2: the server's peer CID is fixed by the first unprotected post-Retry
 * Initial. A subsequent Initial with a different Source Connection ID is
 * discarded on the cleartext SCID, before unprotect, and does not close.
 * The same-SCID control proves the harness would otherwise decrypt and
 * process the frames. An inert first packet must not pin the SCID. */
static void test_server_discards_initial_with_changed_scid(void) {
  YAWT_q_con_set_event_handler(NULL);

  YAWT_Q_Crypto_Cred_t *cred = YAWT_q_crypto_cred_new(NULL, NULL, NULL);
  TEST_ASSERT_NOT_NULL(cred);
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_SERVER, .cred = cred };

  YAWT_Q_Cid_t odcid = { .len = 8 };
  for (int i = 0; i < 8; i++) odcid.id[i] = (uint8_t)(0xE0 + i);
  YAWT_Q_Cid_t rscid = { .len = 20 };
  for (int i = 0; i < 20; i++) rscid.id[i] = (uint8_t)(0xD0 + i);
  YAWT_Q_Cid_t c1 = _pattern_cid(0xC1);
  YAWT_Q_Cid_t c2 = _pattern_cid(0xC2);

  YAWT_Q_RetryToken_t tok;
  memset(&tok, 0, sizeof(tok));
  tok.odcid = odcid;
  tok.scid = rscid;
  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.63", 62003);
  uint8_t token[YAWT_Q_MAX_PKT_SIZE];
  size_t token_len = sizeof(token);
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_retry_token_seal(&tok, peer.addr, peer.len, 1.0, token, &token_len));

  /* An inert post-Retry Initial creates the connection (the token proved the
   * address) but must not pin the SCID: AEAD fails, so the header is not
   * authentic. peer_cid stays empty. */
  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  size_t len = _craft_initial(dgram, sizeof(dgram), &rscid, &c1, token, token_len);
  YAWT_q_con_rx(&ep, dgram, len, &peer, 1.0);
  YAWT_Q_Context_t *con = YAWT_q_con_find_by_cid(&rscid);
  TEST_ASSERT_NOT_NULL(con);
  TestConView view = _view(con);
  TEST_ASSERT_EQUAL_UINT8(0, view.peer_cid.len);
  TEST_ASSERT_FALSE(view.peer_initial_scid_seen);

  /* The decryptable Initial, different SCID, is the first one that unprotects.
   * It is adopted, not discarded. */
  uint8_t pad = 0x00;
  int n = _server_initial(dgram, sizeof(dgram), YAWT_Q_ROLE_CLIENT, &rscid, &c2, &rscid,
                          &pad, 1, token, token_len, 0);
  TEST_ASSERT_TRUE(n >= 1200);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 2.0);
  view = _view(con);
  TEST_ASSERT_TRUE(_cid_eq(&view.peer_cid, &c2));
  TEST_ASSERT_TRUE(view.last_rx == 2.0);

  /* A later Initial with yet another SCID, carrying CONNECTION_CLOSE. Discarded
   * before unprotect: not closed, idle timer not refreshed. */
  uint8_t close_frame[4] = { 0x1c, 0x00, 0x00, 0x00 };
  YAWT_Q_Cid_t c3 = _pattern_cid(0xC3);
  n = _server_initial(dgram, sizeof(dgram), YAWT_Q_ROLE_CLIENT, &rscid, &c3, &rscid,
                      close_frame, sizeof(close_frame), NULL, 0, 1);
  TEST_ASSERT_TRUE(n >= 1200);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 3.0);
  view = _view(con);
  TEST_ASSERT_TRUE(_cid_eq(&view.peer_cid, &c2));
  TEST_ASSERT_TRUE(view.last_rx == 2.0);
  TEST_ASSERT_EQUAL_INT(0, view.state_flags & YAWT_Q_STATE_PEER_CLOSE_DRAINING);

  /* Control: same payload and keys, but the recorded SCID — this must decrypt
   * and the close must be processed, proving the discard above is the §7.2
   * check and not a decrypt failure. */
  n = _server_initial(dgram, sizeof(dgram), YAWT_Q_ROLE_CLIENT, &rscid, &c2, &rscid,
                      close_frame, sizeof(close_frame), NULL, 0, 2);
  TEST_ASSERT_TRUE(n >= 1200);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 4.0);
  view = _view(con);
  TEST_ASSERT_TRUE(view.state_flags & YAWT_Q_STATE_PEER_CLOSE_DRAINING);

  free(peer.addr);
  YAWT_q_con_free(&con);
  YAWT_q_crypto_cred_free(&cred);
  YAWT_q_con_set_event_handler(NULL);
}

/* Stateless replies are one per datagram, and a server Initial under 1200
 * bytes draws none. A leading 0x00 must not slip the size check. The client
 * is not closed: there is no connection. */
static void test_server_one_stateless_reply_per_datagram(void) {
  YAWT_Q_Crypto_Cred_t *cred = YAWT_q_crypto_cred_new(NULL, NULL, NULL);
  TEST_ASSERT_NOT_NULL(cred);
  YAWT_Q_Endpoint_t ep_nocred = { .role = YAWT_Q_ROLE_SERVER };
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_SERVER, .cred = cred };
  YAWT_Q_Cid_t dcid = { .len = 8 };
  YAWT_Q_Cid_t scid = { .len = 8 };
  for (int i = 0; i < 8; i++) {
    dcid.id[i] = (uint8_t)(0x11 + i);
    scid.id[i] = (uint8_t)(0x21 + i);
  }
  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.70", 62010);
  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  YAWT_q_con_set_event_handler(_capture_tx);

  /* Leading padding, datagram well under 1200: no Retry, no connection. */
  dgram[0] = 0x00;
  size_t one = _bare_initial(dgram + 1, sizeof(dgram) - 1, &dcid, &scid, NULL, 0);
  TEST_ASSERT_TRUE(one >= 21);
  TEST_ASSERT_TRUE(1 + one < 1200);
  g_tx_count = 0;
  YAWT_q_con_rx(&ep_nocred, dgram, 1 + one, &peer, 1.0);
  TEST_ASSERT_EQUAL_INT(0, g_tx_count);
  TEST_ASSERT_NULL(YAWT_q_con_find_by_cid(&dcid));

  /* Many tokenless Initials in one >= 1200-byte datagram: exactly one Retry. */
  size_t off = 0;
  int packed = 0;
  while (off + 64 < 1200) {
    size_t n = _bare_initial(dgram + off, sizeof(dgram) - off, &dcid, &scid, NULL, 0);
    TEST_ASSERT_TRUE(n >= 21);
    off += n;
    packed++;
  }
  TEST_ASSERT_TRUE(packed > 1);
  memset(dgram + off, 0, 1200 - off);
  g_tx_count = 0;
  YAWT_q_con_rx(&ep_nocred, dgram, 1200, &peer, 2.0);
  TEST_ASSERT_EQUAL_INT(1, g_tx_count);
  TEST_ASSERT_EQUAL_UINT8(0xF0, g_tx[0] & 0xF0);
  TEST_ASSERT_NULL(YAWT_q_con_find_by_cid(&dcid));

  /* Many Initials carrying a 1-byte token of our type: one short close. */
  uint8_t bad[1] = { 0x01 };
  off = 0;
  packed = 0;
  while (off + 64 < 1200) {
    size_t n = _bare_initial(dgram + off, sizeof(dgram) - off, &dcid, &scid, bad, 1);
    TEST_ASSERT_TRUE(n >= 21);
    off += n;
    packed++;
  }
  TEST_ASSERT_TRUE(packed > 1);
  memset(dgram + off, 0, 1200 - off);
  g_tx_count = 0;
  YAWT_q_con_rx(&ep, dgram, 1200, &peer, 3.0);
  TEST_ASSERT_EQUAL_INT(1, g_tx_count);
  TEST_ASSERT_EQUAL_UINT8(0xC0, g_tx[0] & 0xF0);
  TEST_ASSERT_TRUE(g_tx_len < 1200);
  TEST_ASSERT_NULL(YAWT_q_con_find_by_cid(&dcid));

  YAWT_q_con_set_event_handler(NULL);
  free(peer.addr);
  YAWT_q_crypto_cred_free(&cred);
}

/* A client receiving an Initial for an unknown DCID must discard it, never
 * enter the server Retry/INVALID_TOKEN gate or spawn a server connection. */
static void test_client_ignores_unknown_dcid_initial(void) {
  YAWT_Q_Crypto_Cred_t *cred = YAWT_q_crypto_cred_new(NULL, NULL, NULL);
  TEST_ASSERT_NOT_NULL(cred);
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_CLIENT, .cred = cred };
  YAWT_Q_Context_t *con = _connect_client(&ep, 1.0);

  YAWT_Q_Cid_t stranger_dcid = _pattern_cid(0xAA);
  YAWT_Q_Cid_t stranger_scid = _pattern_cid(0xBB);
  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.71", 62011);
  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];

  YAWT_q_con_set_event_handler(_capture_tx);

  /* Short tokenless Initial (previously skipped <1200 and sent a Retry). */
  size_t bare = _bare_initial(dgram, sizeof(dgram), &stranger_dcid, &stranger_scid, NULL, 0);
  TEST_ASSERT_TRUE(bare >= 21);
  g_tx_count = 0;
  YAWT_q_con_rx(&ep, dgram, bare, &peer, 2.0);
  TEST_ASSERT_EQUAL_INT(0, g_tx_count);
  TEST_ASSERT_NULL(YAWT_q_con_find_by_cid(&stranger_dcid));

  /* 1200-byte Initial carrying a {0x01} token (must not send INVALID_TOKEN). */
  uint8_t bad[1] = { 0x01 };
  size_t full = _craft_initial(dgram, sizeof(dgram), &stranger_dcid, &stranger_scid, bad, 1);
  g_tx_count = 0;
  YAWT_q_con_rx(&ep, dgram, full, &peer, 3.0);
  TEST_ASSERT_EQUAL_INT(0, g_tx_count);
  TEST_ASSERT_NULL(YAWT_q_con_find_by_cid(&stranger_dcid));

  YAWT_q_con_set_event_handler(NULL);
  free(peer.addr);
  YAWT_q_con_free(&con);
  YAWT_q_crypto_cred_free(&cred);
}

/* A server connection created from a valid Retry token whose Initial fails
 * AEAD must still have its idle timer armed so con_maintain reaps it. */
static void test_server_zombie_after_inert_retried_initial_times_out(void) {
  YAWT_q_con_set_event_handler(NULL);
  YAWT_Q_Crypto_Cred_t *cred = YAWT_q_crypto_cred_new(NULL, NULL, NULL);
  TEST_ASSERT_NOT_NULL(cred);
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_SERVER, .cred = cred };

  YAWT_Q_Cid_t odcid = { .len = 8 };
  for (int i = 0; i < 8; i++) odcid.id[i] = (uint8_t)(0x50 + i);
  YAWT_Q_Cid_t rscid = _pattern_cid(0x66);
  YAWT_Q_Cid_t cscid = _pattern_cid(0x77);

  YAWT_Q_RetryToken_t tok;
  memset(&tok, 0, sizeof(tok));
  tok.odcid = odcid;
  tok.scid = rscid;
  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.72", 62012);
  uint8_t token[YAWT_Q_MAX_PKT_SIZE];
  size_t token_len = sizeof(token);
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_retry_token_seal(&tok, peer.addr, peer.len, 10.0, token, &token_len));

  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  size_t len = _craft_initial(dgram, sizeof(dgram), &rscid, &cscid, token, token_len);
  YAWT_q_con_rx(&ep, dgram, len, &peer, 10.0);
  YAWT_Q_Context_t *con = YAWT_q_con_find_by_cid(&rscid);
  TEST_ASSERT_NOT_NULL(con);
  TestConView view = _view(con);
  TEST_ASSERT_TRUE(view.last_rx == 10.0);

  /* Advance well past default idle timeout; maintenance must reap it. */
  YAWT_q_con_maintain(1000.0);
  TEST_ASSERT_NULL(YAWT_q_con_find_by_cid(&rscid));

  free(peer.addr);
  YAWT_q_crypto_cred_free(&cred);
}

/* Server-chosen Retry SCIDs may be shorter than 8 bytes (even 0 bytes) per
 * RFC 9000 §7.2 / §17.2.5; client Initial key re-derivation must accept them. */
static void test_client_accepts_short_retry_scid(void) {
  YAWT_Q_Crypto_Cred_t *cred = YAWT_q_crypto_cred_new(NULL, NULL, NULL);
  TEST_ASSERT_NOT_NULL(cred);
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_CLIENT, .cred = cred };
  YAWT_Q_Context_t *con = _connect_client(&ep, 1.0);

  TestConView view = _view(con);
  YAWT_Q_Cid_t ours = view.local_cid;
  YAWT_Q_Cid_t odcid = view.original_dcid;
  YAWT_Q_Cid_t short_scid = { .len = 0 };   /* legal zero-length Retry SCID */

  uint8_t token[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  int n = _encode_retry(dgram, sizeof(dgram), &odcid, 1, &ours, &short_scid,
                        token, sizeof(token));
  TEST_ASSERT_TRUE(n > 21);

  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.73", 62013);
  g_tx_count = 0;
  YAWT_q_con_set_event_handler(_capture_tx);
  YAWT_q_con_rx(&ep, dgram, (size_t)n, &peer, 2.0);
  YAWT_q_con_set_event_handler(NULL);

  view = _view(con);
  TEST_ASSERT_TRUE(view.retry_token_present);
  TEST_ASSERT_EQUAL_UINT8(0, view.peer_cid.len);
  TEST_ASSERT_TRUE(g_tx_count >= 1);

  free(peer.addr);
  YAWT_q_con_free(&con);
  YAWT_q_crypto_cred_free(&cred);
}

/* RFC 9000 §7.2: client's first Initial DCID MUST be >= 8 bytes. Server must
 * discard shorter DCIDs before sending Retry, and open() rejects odcid < 8. */
static void test_server_rejects_short_client_odcid(void) {
  YAWT_Q_Endpoint_t ep = { .role = YAWT_Q_ROLE_SERVER };
  YAWT_Q_PeerAddr_t peer = ipv4("203.0.113.74", 62014);

  YAWT_Q_Cid_t short_dcid = { .len = 4, .id = { 1, 2, 3, 4 } };
  YAWT_Q_Cid_t scid = { .len = 8, .id = { 9, 8, 7, 6, 5, 4, 3, 2 } };
  uint8_t dgram[YAWT_Q_MAX_PKT_SIZE];
  size_t len = _craft_initial(dgram, sizeof(dgram), &short_dcid, &scid, NULL, 0);

  g_tx_count = 0;
  YAWT_q_con_set_event_handler(_capture_tx);
  YAWT_q_con_rx(&ep, dgram, len, &peer, 1.0);
  YAWT_q_con_set_event_handler(NULL);
  TEST_ASSERT_EQUAL_INT(0, g_tx_count);
  TEST_ASSERT_NULL(YAWT_q_con_find_by_cid(&short_dcid));

  /* Token carrying odcid < 8 must fail open as INVALID. */
  YAWT_Q_RetryToken_t tok;
  memset(&tok, 0, sizeof(tok));
  tok.odcid = short_dcid;
  tok.scid = _pattern_cid(0x88);
  uint8_t token[YAWT_Q_MAX_PKT_SIZE];
  size_t token_len = sizeof(token);
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_retry_token_seal(&tok, peer.addr, peer.len, 1.0, token, &token_len));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_RETRY_TOKEN_INVALID,
                        YAWT_q_crypto_retry_token_open(token, token_len, peer.addr, peer.len, &tok.scid, 1.0, NULL));

  free(peer.addr);
}

void test_retry_register(void) {
  gnutls_global_init();
  RUN_TEST(test_retry_integrity_rfc_vector);
  RUN_TEST(test_retry_build_verifies_and_advertises_scid);
  RUN_TEST(test_retry_token_roundtrip);
  RUN_TEST(test_retry_token_other_and_invalid);
  RUN_TEST(test_retry_token_scid_equals_odcid_rejected);
  RUN_TEST(test_retry_token_dcid_mismatch_rejected);
  RUN_TEST(test_retry_token_expiry_uses_caller_now);
  RUN_TEST(test_con_rx_rejects_missing_endpoint_and_peer);
  RUN_TEST(test_con_rx_retries_tokenless_initial);
  RUN_TEST(test_con_rx_invalid_token_gets_no_retry);
  RUN_TEST(test_client_adopts_server_initial_scid_after_retry);
  RUN_TEST(test_client_records_zero_length_server_initial_scid);
  RUN_TEST(test_client_discards_retry_after_server_initial);
  RUN_TEST(test_server_discards_initial_with_changed_scid);
  RUN_TEST(test_server_one_stateless_reply_per_datagram);
  RUN_TEST(test_client_ignores_unknown_dcid_initial);
  RUN_TEST(test_server_zombie_after_inert_retried_initial_times_out);
  RUN_TEST(test_client_accepts_short_retry_scid);
  RUN_TEST(test_server_rejects_short_client_odcid);
}

#include "unity.h"
#include "crypt.h"
#include "test_transport_params.h"
#include <string.h>

// RFC 9000 §7.4 / §18.2 validation. The decoder is a pure function over the
// transport-parameters extension, so cases build raw bytes instead of driving
// a TLS handshake to produce a malformed peer.

// RFC 9000 §18.2 parameter IDs, repeated here so the test reads as the wire
// format rather than as crypt.c's private constants.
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

#define TP_ERR YAWT_Q_ERR_TRANSPORT_PARAMETER_ERROR

static size_t put_varint(uint8_t *buf, uint64_t value) {
  uint64_t written = 0;
  if (YAWT_q_varint_encode(value, buf, 8, &written) != YAWT_Q_OK) return 0;
  return (size_t)written;
}

static size_t add_param(uint8_t *buf, size_t off, uint64_t id,
                        const uint8_t *value, size_t value_len) {
  off += put_varint(buf + off, id);
  off += put_varint(buf + off, value_len);
  if (value_len > 0) memcpy(buf + off, value, value_len);
  return off + value_len;
}

static size_t add_u64(uint8_t *buf, size_t off, uint64_t id, uint64_t value) {
  uint8_t encoded[8];
  size_t encoded_len = put_varint(encoded, value);
  return add_param(buf, off, id, encoded, encoded_len);
}

// The peer's role is the opposite of ours. CIDs are arbitrary but fixed; the
// decoder compares them byte-for-byte.
static YAWT_Q_TpContext_t make_ctx(YAWT_Q_Con_Role_t role, bool used_retry) {
  YAWT_Q_TpContext_t ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.role = role;
  ctx.original_dcid.len = 8;
  for (int i = 0; i < 8; i++) ctx.original_dcid.id[i] = (uint8_t)(0xa0 + i);
  ctx.peer_initial_scid.len = 5;
  for (int i = 0; i < 5; i++) ctx.peer_initial_scid.id[i] = (uint8_t)(0x50 + i);
  ctx.have_peer_initial_scid = true;
  ctx.used_retry = used_retry;
  ctx.retry_scid.len = 3;
  for (int i = 0; i < 3; i++) ctx.retry_scid.id[i] = (uint8_t)(0x70 + i);
  return ctx;
}

// A valid base: the server sends 0x00 + 0x0f (and 0x10 after Retry); the client
// sends only 0x0f. Every test appends its case to this.
static size_t add_cid_base(uint8_t *buf, size_t off, const YAWT_Q_TpContext_t *ctx) {
  if (ctx->role == YAWT_Q_ROLE_CLIENT) {
    off = add_param(buf, off, TP_ORIGINAL_DCID,
                    ctx->original_dcid.id, ctx->original_dcid.len);
    if (ctx->used_retry) {
      off = add_param(buf, off, TP_RETRY_SCID,
                      ctx->retry_scid.id, ctx->retry_scid.len);
    }
  }
  return add_param(buf, off, TP_INITIAL_SCID,
                   ctx->peer_initial_scid.id, ctx->peer_initial_scid.len);
}

static YAWT_Err_t decode(const YAWT_Q_TpContext_t *ctx,
                         const uint8_t *buf, size_t len) {
  YAWT_Q_FlowControl_t fc;
  return YAWT_q_crypto_decode_transport_params(buf, len, ctx, &fc);
}

static void test_tp_accepts_valid_client_params(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_SERVER, false);
  uint8_t buf[512];
  size_t off = add_cid_base(buf, 0, &ctx);
  off = add_u64(buf, off, TP_MAX_IDLE_TIMEOUT, 30000);
  off = add_u64(buf, off, TP_INITIAL_MAX_DATA, 1048576);
  off = add_u64(buf, off, TP_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, 1000);
  off = add_u64(buf, off, TP_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE, 2000);
  off = add_u64(buf, off, TP_INITIAL_MAX_STREAM_DATA_UNI, 3000);
  off = add_u64(buf, off, TP_INITIAL_MAX_STREAMS_BIDI, 16);
  off = add_u64(buf, off, TP_INITIAL_MAX_STREAMS_UNI, 8);
  off = add_param(buf, off, TP_DISABLE_ACTIVE_MIGRATION, NULL, 0);
  off = add_u64(buf, off, TP_MAX_DATAGRAM_FRAME_SIZE, 1200);
  off = add_param(buf, off, TP_RESET_STREAM_AT, NULL, 0);

  YAWT_Q_FlowControl_t fc;
  TEST_ASSERT_EQUAL_INT(YAWT_Q_OK,
                        YAWT_q_crypto_decode_transport_params(buf, off, &ctx, &fc));
  TEST_ASSERT_EQUAL_UINT64(30000, fc.max_idle_timeout);
  TEST_ASSERT_EQUAL_UINT64(1048576, fc.max_data);
  TEST_ASSERT_EQUAL_UINT64(1000, fc.max_stream_data_bidi_local);
  TEST_ASSERT_EQUAL_UINT64(2000, fc.max_stream_data_bidi_remote);
  TEST_ASSERT_EQUAL_UINT64(3000, fc.max_stream_data_uni);
  TEST_ASSERT_EQUAL_UINT64(16, fc.max_streams_bidi);
  TEST_ASSERT_EQUAL_UINT64(8, fc.max_streams_uni);
  TEST_ASSERT_TRUE(fc.disable_active_migration);
  TEST_ASSERT_EQUAL_UINT64(1200, fc.max_datagram_frame_size);
  TEST_ASSERT_EQUAL_UINT64(0, fc.max_udp_payload_size);
}

static void test_tp_accepts_valid_server_params(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_CLIENT, false);
  uint8_t token[16];
  for (int i = 0; i < 16; i++) token[i] = (uint8_t)(0x30 + i);

  uint8_t buf[512];
  size_t off = add_cid_base(buf, 0, &ctx);
  off = add_param(buf, off, TP_STATELESS_RESET_TOKEN, token, sizeof(token));
  off = add_u64(buf, off, TP_MAX_UDP_PAYLOAD_SIZE, 1200);
  off = add_u64(buf, off, TP_ACK_DELAY_EXPONENT, 20);
  off = add_u64(buf, off, TP_MAX_ACK_DELAY, (1ULL << 14) - 1);
  off = add_u64(buf, off, TP_ACTIVE_CONNECTION_ID_LIMIT, 2);

  TEST_ASSERT_EQUAL_INT(YAWT_Q_OK, decode(&ctx, buf, off));
}

static void test_tp_ignores_unknown_params(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_CLIENT, false);
  uint8_t buf[128];
  size_t off = add_cid_base(buf, 0, &ctx);
  static const uint8_t unknown[] = { 0xde, 0xad, 0xbe, 0xef };
  off = add_param(buf, off, 0x2a, unknown, sizeof(unknown));

  TEST_ASSERT_EQUAL_INT(YAWT_Q_OK, decode(&ctx, buf, off));
}

static void test_tp_rejects_duplicate_param(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_SERVER, false);
  uint8_t buf[256];
  size_t off = add_cid_base(buf, 0, &ctx);
  off = add_u64(buf, off, TP_INITIAL_MAX_DATA, 100);
  off = add_u64(buf, off, TP_INITIAL_MAX_DATA, 200);

  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));
}

static void test_tp_rejects_duplicate_cid_param(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_SERVER, false);
  uint8_t buf[256];
  size_t off = add_cid_base(buf, 0, &ctx);
  off = add_param(buf, off, TP_INITIAL_SCID,
                  ctx.peer_initial_scid.id, ctx.peer_initial_scid.len);

  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));
}

static void test_tp_rejects_truncated_parameter(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_SERVER, false);
  uint8_t buf[256];
  size_t off = add_cid_base(buf, 0, &ctx);
  // id=0x04, declared length 4, only two value bytes present.
  off += put_varint(buf + off, TP_INITIAL_MAX_DATA);
  off += put_varint(buf + off, 4);
  buf[off++] = 0x40;
  buf[off++] = 0x01;

  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));
}

static void test_tp_rejects_value_with_trailing_bytes(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_SERVER, false);
  uint8_t buf[256];
  size_t off = add_cid_base(buf, 0, &ctx);
  // id=0x04, length 2, but the value is a one-byte varint plus junk.
  off += put_varint(buf + off, TP_INITIAL_MAX_DATA);
  off += put_varint(buf + off, 2);
  buf[off++] = 0x05;
  buf[off++] = 0x00;

  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));
}

static void test_tp_rejects_zero_length_param_with_value(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_SERVER, false);
  uint8_t buf[256];
  size_t off = add_cid_base(buf, 0, &ctx);
  static const uint8_t one = 0;
  off = add_param(buf, off, TP_DISABLE_ACTIVE_MIGRATION, &one, 1);

  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));
}

// RFC 9000 §18.2 value ranges. Each helper checks the boundary and the value
// just outside it.
static void assert_u64_range(uint64_t id, uint64_t valid, uint64_t invalid) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_CLIENT, false);
  uint8_t buf[256];
  size_t base = add_cid_base(buf, 0, &ctx);

  size_t off = add_u64(buf, base, id, valid);
  TEST_ASSERT_EQUAL_INT(YAWT_Q_OK, decode(&ctx, buf, off));

  off = add_u64(buf, base, id, invalid);
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));
}

static void test_tp_range_max_udp_payload_size(void) {
  assert_u64_range(TP_MAX_UDP_PAYLOAD_SIZE, 1200, 1199);

  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_CLIENT, false);
  uint8_t buf[256];
  size_t off = add_u64(buf, add_cid_base(buf, 0, &ctx), TP_MAX_UDP_PAYLOAD_SIZE, 1200);
  YAWT_Q_FlowControl_t fc;
  TEST_ASSERT_EQUAL_INT(YAWT_Q_OK,
                        YAWT_q_crypto_decode_transport_params(buf, off, &ctx, &fc));
  TEST_ASSERT_EQUAL_UINT64(1200, fc.max_udp_payload_size);
}

static void test_tp_range_ack_delay_exponent(void) {
  assert_u64_range(TP_ACK_DELAY_EXPONENT, 20, 21);
}

static void test_tp_range_max_ack_delay(void) {
  assert_u64_range(TP_MAX_ACK_DELAY, (1ULL << 14) - 1, 1ULL << 14);
}

static void test_tp_range_active_cid_limit(void) {
  assert_u64_range(TP_ACTIVE_CONNECTION_ID_LIMIT, 2, 1);
}

static void test_tp_range_streams_bidi(void) {
  assert_u64_range(TP_INITIAL_MAX_STREAMS_BIDI, 1ULL << 60, (1ULL << 60) + 1);
}

static void test_tp_range_streams_uni(void) {
  assert_u64_range(TP_INITIAL_MAX_STREAMS_UNI, 1ULL << 60, (1ULL << 60) + 1);
}

// RFC 9000 §18.2: a client MUST NOT send any server-only parameter, and a
// server MUST treat receipt as TRANSPORT_PARAMETER_ERROR.
static void test_tp_rejects_server_only_params_from_client(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_SERVER, false);
  uint8_t buf[256];
  size_t base = add_cid_base(buf, 0, &ctx);

  size_t off = add_param(buf, base, TP_ORIGINAL_DCID,
                         ctx.original_dcid.id, ctx.original_dcid.len);
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));

  uint8_t token[16] = {0};
  off = add_param(buf, base, TP_STATELESS_RESET_TOKEN, token, sizeof(token));
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));

  // 4+2 IPv4, 16+2 IPv6, one CID-length byte, 8-byte CID, 16-byte token.
  uint8_t preferred[49] = {0};
  preferred[24] = 8;
  off = add_param(buf, base, TP_PREFERRED_ADDRESS, preferred, sizeof(preferred));
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));

  off = add_param(buf, base, TP_RETRY_SCID,
                  ctx.retry_scid.id, ctx.retry_scid.len);
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));
}

static void test_tp_requires_initial_scid(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_SERVER, false);
  uint8_t buf[128];
  size_t off = add_u64(buf, 0, TP_INITIAL_MAX_DATA, 100);

  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));
}

static void test_tp_rejects_wrong_initial_scid(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_SERVER, false);
  uint8_t buf[128];
  uint8_t wrong[5] = { 0x50, 0x51, 0x52, 0x53, 0x54 };
  wrong[4] = 0xff;
  size_t off = add_param(buf, 0, TP_INITIAL_SCID, wrong, sizeof(wrong));

  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));

  // An over-long CID is invalid before the comparison runs.
  uint8_t overlong[YAWT_Q_CID_LEN + 1] = {0};
  off = add_param(buf, 0, TP_INITIAL_SCID, overlong, sizeof(overlong));
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));
}

static void test_tp_requires_original_dcid_for_client(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_CLIENT, false);
  uint8_t buf[128];
  size_t off = add_param(buf, 0, TP_INITIAL_SCID,
                         ctx.peer_initial_scid.id, ctx.peer_initial_scid.len);

  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));
}

static void test_tp_retry_binding(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_CLIENT, true);
  uint8_t buf[256];

  // Retry accepted but 0x10 omitted.
  size_t off = add_param(buf, 0, TP_ORIGINAL_DCID,
                         ctx.original_dcid.id, ctx.original_dcid.len);
  off = add_param(buf, off, TP_INITIAL_SCID,
                  ctx.peer_initial_scid.id, ctx.peer_initial_scid.len);
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));

  // 0x10 present but not the Retry SCID.
  uint8_t wrong[3] = { 0x70, 0x71, 0x73 };
  off = add_param(buf, off, TP_RETRY_SCID, wrong, sizeof(wrong));
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));

  // The exact Retry SCID completes the binding.
  off = add_param(buf, 0, TP_ORIGINAL_DCID,
                  ctx.original_dcid.id, ctx.original_dcid.len);
  off = add_param(buf, off, TP_RETRY_SCID,
                  ctx.retry_scid.id, ctx.retry_scid.len);
  off = add_param(buf, off, TP_INITIAL_SCID,
                  ctx.peer_initial_scid.id, ctx.peer_initial_scid.len);
  TEST_ASSERT_EQUAL_INT(YAWT_Q_OK, decode(&ctx, buf, off));
}

static void test_tp_preferred_address_shape(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_CLIENT, false);
  uint8_t buf[256];
  size_t base = add_cid_base(buf, 0, &ctx);

  uint8_t preferred[49] = {0};
  preferred[24] = 8;
  size_t off = add_param(buf, base, TP_PREFERRED_ADDRESS,
                         preferred, sizeof(preferred));
  TEST_ASSERT_EQUAL_INT(YAWT_Q_OK, decode(&ctx, buf, off));

  // Zero-length preferred-address CID is forbidden by §18.2.
  preferred[24] = 0;
  off = add_param(buf, base, TP_PREFERRED_ADDRESS, preferred, 41);
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));

  // CID length above the 20-byte cap.
  preferred[24] = YAWT_Q_CID_LEN + 1;
  off = add_param(buf, base, TP_PREFERRED_ADDRESS, preferred, 41);
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));

  // Declared length does not match the CID length byte (8-byte CID, 48 bytes).
  preferred[24] = 8;
  off = add_param(buf, base, TP_PREFERRED_ADDRESS, preferred, 48);
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, buf, off));

  // A server with a zero-length handshake CID must not offer a preferred
  // address. Rebuild the base with a zero-length 0x0f so the final CID check
  // would otherwise pass.
  YAWT_Q_TpContext_t zero = ctx;
  zero.peer_initial_scid.len = 0;
  size_t zbase = add_param(buf, 0, TP_ORIGINAL_DCID,
                           zero.original_dcid.id, zero.original_dcid.len);
  zbase = add_param(buf, zbase, TP_INITIAL_SCID, NULL, 0);
  TEST_ASSERT_EQUAL_INT(YAWT_Q_OK, decode(&zero, buf, zbase));

  off = add_param(buf, zbase, TP_PREFERRED_ADDRESS, preferred, sizeof(preferred));
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&zero, buf, off));
}

static void test_tp_rejects_truncated_header(void) {
  YAWT_Q_TpContext_t ctx = make_ctx(YAWT_Q_ROLE_SERVER, false);
  // 0xc0 starts an 8-byte varint but the buffer ends immediately.
  static const uint8_t truncated[] = { 0xc0 };
  TEST_ASSERT_EQUAL_INT(TP_ERR, decode(&ctx, truncated, sizeof(truncated)));
}

void test_transport_params_register(void) {
  RUN_TEST(test_tp_accepts_valid_client_params);
  RUN_TEST(test_tp_accepts_valid_server_params);
  RUN_TEST(test_tp_ignores_unknown_params);
  RUN_TEST(test_tp_rejects_duplicate_param);
  RUN_TEST(test_tp_rejects_duplicate_cid_param);
  RUN_TEST(test_tp_rejects_truncated_parameter);
  RUN_TEST(test_tp_rejects_value_with_trailing_bytes);
  RUN_TEST(test_tp_rejects_zero_length_param_with_value);
  RUN_TEST(test_tp_range_max_udp_payload_size);
  RUN_TEST(test_tp_range_ack_delay_exponent);
  RUN_TEST(test_tp_range_max_ack_delay);
  RUN_TEST(test_tp_range_active_cid_limit);
  RUN_TEST(test_tp_range_streams_bidi);
  RUN_TEST(test_tp_range_streams_uni);
  RUN_TEST(test_tp_rejects_server_only_params_from_client);
  RUN_TEST(test_tp_requires_initial_scid);
  RUN_TEST(test_tp_rejects_wrong_initial_scid);
  RUN_TEST(test_tp_requires_original_dcid_for_client);
  RUN_TEST(test_tp_retry_binding);
  RUN_TEST(test_tp_preferred_address_shape);
  RUN_TEST(test_tp_rejects_truncated_header);
}

#include "unity.h"
#include <stdint.h>
#include <string.h>
#include "h3.h"
#include "h3_header.h"
#include "h3_types.h"
#include "h3_fixture.h"
#include "quic.h"
#include "security.h"
#include "qpack.h"

#define IO_BUF 4096

static size_t encode_frame(uint8_t *out, uint64_t type,
                           const uint8_t *payload, size_t len) {
  size_t hdr = YAWT_h3_encode_frame_header(type, len, out);
  if (payload && len) memcpy(out + hdr, payload, len);
  return hdr + len;
}

static YAWT_H3_Error_t feed_frame(H3TestStream *s, uint64_t type,
                                  const uint8_t *payload, size_t len,
                                  size_t *cursor) {
  uint8_t buf[IO_BUF];
  size_t n = encode_frame(buf, type, payload, len);
  return h3_test_feed(s, buf, n, 0, 0, cursor);
}

static size_t settings_payload(const YAWT_H3_Settings_t *settings,
                               uint8_t *buf, size_t cap) {
  size_t len = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_OK,
                    YAWT_h3_settings_encode(settings, buf, cap, &len));
  return len;
}

static void expect_view(H3TestStream *s, uint64_t stream_type,
                        uint64_t frame_type, size_t payload_len) {
  H3TestView v;
  h3_test_view(s, &v);
  TEST_ASSERT_EQUAL_UINT64(stream_type, v.stream_type);
  TEST_ASSERT_EQUAL_UINT64(frame_type, v.frame_type);
  TEST_ASSERT_EQUAL_UINT64(payload_len, v.payload_len);
}

static void decode_settings(const uint8_t *payload, size_t len,
                            YAWT_H3_Settings_t *out) {
  YAWT_Q_ReadCursor_t rc = {
    .data = (uint8_t *)payload,
    .len = len,
    .cursor = 0,
    .err = YAWT_Q_OK,
  };
  TEST_ASSERT_EQUAL(YAWT_H3_OK, YAWT_h3_settings_decode(&rc, out));
}

static void test_settings_frame_on_bidi_stream(void) {
  H3TestStream *s = h3_test_stream_new(0);
  TEST_ASSERT_NOT_NULL(s);

  YAWT_H3_Settings_t settings = {0};
  YAWT_h3_setting_set(&settings, YAWT_H3_IDX_MAX_FIELD_SECTION_SIZE, 1000);
  YAWT_h3_setting_set(&settings, YAWT_H3_IDX_QPACK_MAX_TABLE_CAPACITY, 2000);
  uint8_t payload[256];
  size_t payload_len = settings_payload(&settings, payload, sizeof(payload));

  size_t cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_OK,
                    feed_frame(s, YAWT_H3_FRAME_SETTINGS, payload,
                               payload_len, &cursor));
  expect_view(s, YAWT_H3_STREAM_FRAME, YAWT_H3_FRAME_SETTINGS, payload_len);

  H3TestView v;
  h3_test_view(s, &v);
  TEST_ASSERT_NOT_NULL(v.payload);
  YAWT_H3_Settings_t out = {0};
  decode_settings(v.payload, v.payload_len, &out);
  TEST_ASSERT_EQUAL_UINT64(1000, out.vals[YAWT_H3_IDX_MAX_FIELD_SECTION_SIZE]);
  TEST_ASSERT_EQUAL_UINT64(2000, out.vals[YAWT_H3_IDX_QPACK_MAX_TABLE_CAPACITY]);
  h3_test_stream_free(s);
}

static void test_settings_out_of_order_chunks(void) {
  H3TestStream *s = h3_test_stream_new(4);
  TEST_ASSERT_NOT_NULL(s);

  YAWT_H3_Settings_t a = {0}, b = {0};
  YAWT_h3_setting_set(&a, YAWT_H3_IDX_QPACK_MAX_TABLE_CAPACITY, 500);
  YAWT_h3_setting_set(&b, YAWT_H3_IDX_MAX_FIELD_SECTION_SIZE, 1500);
  uint8_t pa[256], pb[256];
  size_t la = settings_payload(&a, pa, sizeof(pa));
  size_t lb = settings_payload(&b, pb, sizeof(pb));

  uint8_t buf[IO_BUF];
  size_t n = encode_frame(buf, YAWT_H3_FRAME_SETTINGS, pb, lb);
  n += encode_frame(buf + n, YAWT_H3_FRAME_SETTINGS, pa, la);

  size_t cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_OK, h3_test_feed(s, buf, n, 0, 0, &cursor));
  H3TestView v;
  h3_test_view(s, &v);
  YAWT_H3_Settings_t out = {0};
  decode_settings(v.payload, v.payload_len, &out);
  TEST_ASSERT_EQUAL_UINT64(1500, out.vals[YAWT_H3_IDX_MAX_FIELD_SECTION_SIZE]);
  TEST_ASSERT_EQUAL_UINT64(0, out.vals[YAWT_H3_IDX_QPACK_MAX_TABLE_CAPACITY]);

  TEST_ASSERT_EQUAL(YAWT_H3_OK, h3_test_parse_next(s, &cursor));
  h3_test_view(s, &v);
  memset(&out, 0, sizeof(out));
  decode_settings(v.payload, v.payload_len, &out);
  TEST_ASSERT_EQUAL_UINT64(500, out.vals[YAWT_H3_IDX_QPACK_MAX_TABLE_CAPACITY]);
  h3_test_stream_free(s);
}

static void test_settings_frame_header_only(void) {
  H3TestStream *s = h3_test_stream_new(0);
  TEST_ASSERT_NOT_NULL(s);
  size_t cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_OK,
                    feed_frame(s, YAWT_H3_FRAME_SETTINGS, NULL, 0, &cursor));
  expect_view(s, YAWT_H3_STREAM_FRAME, YAWT_H3_FRAME_SETTINGS, 0);
  h3_test_stream_free(s);
}

static void test_single_chunk_multiple_frames(void) {
  H3TestStream *s = h3_test_stream_new(3);
  TEST_ASSERT_NOT_NULL(s);

  YAWT_H3_Settings_t a = {0}, b = {0};
  YAWT_h3_setting_set(&a, YAWT_H3_IDX_MAX_FIELD_SECTION_SIZE, 100);
  YAWT_h3_setting_set(&b, YAWT_H3_IDX_MAX_FIELD_SECTION_SIZE, 300);
  uint8_t pa[256], pb[256];
  size_t la = settings_payload(&a, pa, sizeof(pa));
  size_t lb = settings_payload(&b, pb, sizeof(pb));

  uint8_t buf[IO_BUF];
  size_t n = 0;
  buf[n++] = YAWT_H3_STREAM_WIRE_CONTROL;
  n += encode_frame(buf + n, YAWT_H3_FRAME_SETTINGS, pa, la);
  n += encode_frame(buf + n, YAWT_H3_FRAME_SETTINGS, pb, lb);

  size_t cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_OK, h3_test_feed(s, buf, n, 0, 0, &cursor));
  expect_view(s, YAWT_H3_STREAM_CONTROL, YAWT_H3_FRAME_SETTINGS, la);

  H3TestView v;
  h3_test_view(s, &v);
  YAWT_H3_Settings_t out = {0};
  decode_settings(v.payload, v.payload_len, &out);
  TEST_ASSERT_EQUAL_UINT64(100, out.vals[YAWT_H3_IDX_MAX_FIELD_SECTION_SIZE]);

  TEST_ASSERT_EQUAL(YAWT_H3_OK, h3_test_parse_next(s, &cursor));
  h3_test_view(s, &v);
  memset(&out, 0, sizeof(out));
  decode_settings(v.payload, v.payload_len, &out);
  TEST_ASSERT_EQUAL_UINT64(300, out.vals[YAWT_H3_IDX_MAX_FIELD_SECTION_SIZE]);
  h3_test_stream_free(s);
}

static void test_frame_split_across_two_chunks(void) {
  H3TestStream *s = h3_test_stream_new(8);
  TEST_ASSERT_NOT_NULL(s);

  YAWT_H3_Settings_t settings = {0};
  YAWT_h3_setting_set(&settings, YAWT_H3_IDX_QPACK_MAX_TABLE_CAPACITY, 777);
  uint8_t payload[256];
  size_t payload_len = settings_payload(&settings, payload, sizeof(payload));

  uint8_t frame[IO_BUF];
  size_t frame_len = encode_frame(frame, YAWT_H3_FRAME_SETTINGS, payload,
                                  payload_len);
  size_t mid = frame_len / 2;

  size_t cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_ERR_INCOMPLETE,
                    h3_test_feed(s, frame, mid, 0, 0, &cursor));
  cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_OK,
                    h3_test_feed(s, frame + mid, frame_len - mid, mid, 0,
                                 &cursor));
  expect_view(s, YAWT_H3_STREAM_FRAME, YAWT_H3_FRAME_SETTINGS, payload_len);

  H3TestView v;
  h3_test_view(s, &v);
  YAWT_H3_Settings_t out = {0};
  decode_settings(v.payload, v.payload_len, &out);
  TEST_ASSERT_EQUAL_UINT64(777, out.vals[YAWT_H3_IDX_QPACK_MAX_TABLE_CAPACITY]);
  h3_test_stream_free(s);
}

static void test_incomplete_frame_state(void) {
  H3TestStream *s = h3_test_stream_new(8);
  TEST_ASSERT_NOT_NULL(s);
  uint8_t truncated[1] = {0x04};   /* start of a SETTINGS header */
  size_t cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_ERR_INCOMPLETE,
                    h3_test_feed(s, truncated, sizeof(truncated), 0, 0,
                                 &cursor));
  H3TestView v;
  h3_test_view(s, &v);
  TEST_ASSERT_NULL(v.payload);
  h3_test_stream_free(s);
}

static void test_data_frame_no_buffering(void) {
  H3TestStream *s = h3_test_stream_new(12);
  TEST_ASSERT_NOT_NULL(s);
  static const uint8_t data[] = "Hello, HTTP/3!";
  size_t cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_OK,
                    feed_frame(s, YAWT_H3_FRAME_DATA, data,
                               sizeof(data) - 1, &cursor));
  H3TestView v;
  h3_test_view(s, &v);
  TEST_ASSERT_EQUAL_UINT64(YAWT_H3_STREAM_FRAME, v.stream_type);
  TEST_ASSERT_EQUAL_UINT64(YAWT_H3_FRAME_DATA, v.frame_type);
  TEST_ASSERT_EQUAL_UINT64(sizeof(data) - 1, v.payload_len);
  TEST_ASSERT_NULL(v.payload);
  h3_test_stream_free(s);
}

static void test_headers_frame_split_across_chunks(void) {
  H3TestStream *s = h3_test_stream_new(0);
  TEST_ASSERT_NOT_NULL(s);
  static const uint8_t headers[] = "This is a fragmented HEADERS frame test payload";
  size_t headers_len = sizeof(headers) - 1;

  uint8_t frame[IO_BUF];
  size_t frame_len = encode_frame(frame, YAWT_H3_FRAME_HEADERS, headers,
                                  headers_len);
  size_t split = frame_len / 2;

  size_t cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_ERR_INCOMPLETE,
                    h3_test_feed(s, frame, split, 0, 0, &cursor));
  H3TestView v;
  h3_test_view(s, &v);
  TEST_ASSERT_EQUAL_UINT64(YAWT_H3_FRAME_HEADERS, v.frame_type);

  cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_OK,
                    h3_test_feed(s, frame + split, frame_len - split, split, 0,
                                 &cursor));
  h3_test_view(s, &v);
  TEST_ASSERT_EQUAL_UINT64(YAWT_H3_FRAME_HEADERS, v.frame_type);
  TEST_ASSERT_EQUAL_UINT64(headers_len, v.payload_len);
  TEST_ASSERT_NOT_NULL(v.payload);
  h3_test_stream_free(s);
}

typedef struct {
  const char *name;
  uint64_t stream_id;
  int has_prefix;
  uint8_t prefix;
  int has_frame;
  uint64_t frame_type;
  const char *payload;
  YAWT_H3_Error_t err;
  uint64_t stream_type;
  uint64_t view_frame_type;
} StreamTypeCase;

static const StreamTypeCase stream_type_cases[] = {
  {"bidi",           16, 0, 0,    1, YAWT_H3_FRAME_DATA,     "bidi stream data",
   YAWT_H3_OK,      YAWT_H3_STREAM_FRAME,         YAWT_H3_FRAME_DATA},
  {"server-bidi",     5, 0, 0,    1, YAWT_H3_FRAME_DATA,     "server bidi response",
   YAWT_H3_OK,      YAWT_H3_STREAM_FRAME,         YAWT_H3_FRAME_DATA},
  {"control-uni",    19, 1, 0x00, 1, YAWT_H3_FRAME_SETTINGS, "",
   YAWT_H3_OK,      YAWT_H3_STREAM_CONTROL,       YAWT_H3_FRAME_SETTINGS},
  {"qpack-encoder",  19, 1, 0x02, 0, 0,                      NULL,
   YAWT_H3_IGNORED, YAWT_H3_STREAM_QPACK_ENCODER, 0},
  {"qpack-decoder",  23, 1, 0x03, 0, 0,                      NULL,
   YAWT_H3_IGNORED, YAWT_H3_STREAM_QPACK_DECODER, 0},
  {"uni-split",      27, 1, 0x03, 0, 0,                      NULL,
   YAWT_H3_IGNORED, YAWT_H3_STREAM_QPACK_DECODER, 0},
};

static void test_stream_types(void) {
  for (size_t i = 0; i < sizeof(stream_type_cases) / sizeof(stream_type_cases[0]); i++) {
    const StreamTypeCase *c = &stream_type_cases[i];
    H3TestStream *s = h3_test_stream_new(c->stream_id);
    TEST_ASSERT_NOT_NULL(s);

    uint8_t buf[IO_BUF];
    size_t n = 0;
    if (c->has_prefix) buf[n++] = c->prefix;
    if (c->has_frame) {
      size_t len = c->payload ? strlen(c->payload) : 0;
      n += encode_frame(buf + n, c->frame_type,
                        (const uint8_t *)c->payload, len);
    }

    size_t cursor = 0;
    TEST_ASSERT_EQUAL_MESSAGE(c->err,
                              h3_test_feed(s, buf, n, 0, 0, &cursor),
                              c->name);
    H3TestView v;
    h3_test_view(s, &v);
    TEST_ASSERT_EQUAL_UINT64_MESSAGE(c->stream_type, v.stream_type, c->name);
    if (c->has_frame) {
      TEST_ASSERT_EQUAL_UINT64_MESSAGE(c->view_frame_type, v.frame_type,
                                       c->name);
    }
    h3_test_stream_free(s);
  }
}

static void test_h3_parse_frame_null_params(void) {
  YAWT_Q_Frame_Stream_t dummy = {0};
  TEST_ASSERT_EQUAL(YAWT_H3_ERR_INVALID_PARAM,
                    YAWT_h3_parse_frame(NULL, NULL, NULL));
  TEST_ASSERT_EQUAL(YAWT_H3_ERR_INVALID_PARAM,
                    YAWT_h3_parse_frame(&dummy, NULL, NULL));
}

static void test_headers_frame_with_payload(void) {
  H3TestStream *s = h3_test_stream_new(24);
  TEST_ASSERT_NOT_NULL(s);
  static const uint8_t headers[] = {0x00, 0x01, 0x80, 0x00, 0xFF};
  size_t cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_OK,
                    feed_frame(s, YAWT_H3_FRAME_HEADERS, headers,
                               sizeof(headers), &cursor));
  H3TestView v;
  h3_test_view(s, &v);
  TEST_ASSERT_EQUAL_UINT64(YAWT_H3_FRAME_HEADERS, v.frame_type);
  TEST_ASSERT_EQUAL_UINT64(sizeof(headers), v.payload_len);
  TEST_ASSERT_NOT_NULL(v.payload);
  h3_test_stream_free(s);
}

static void test_oversized_headers_frame(void) {
  H3TestStream *s = h3_test_stream_new(0);
  TEST_ASSERT_NOT_NULL(s);

  YAWT_H3_SecurityPolicy_t policy = {0};
  policy.max_field_section_size = 500;
  YAWT_h3_security_set(&policy);

  uint8_t large[1000];
  memset(large, 0xFF, sizeof(large));
  size_t cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_ERR_TOO_LARGE,
                    feed_frame(s, YAWT_H3_FRAME_HEADERS, large,
                               sizeof(large), &cursor));

  YAWT_H3_SecurityPolicy_t defaults = {0};
  defaults.max_field_section_size = 16384;
  YAWT_h3_security_set(&defaults);
  h3_test_stream_free(s);
}

static void test_cursor_advancement(void) {
  H3TestStream *s = h3_test_stream_new(32);
  TEST_ASSERT_NOT_NULL(s);

  YAWT_H3_Settings_t a = {0}, b = {0};
  YAWT_h3_setting_set(&a, YAWT_H3_IDX_QPACK_MAX_TABLE_CAPACITY, 100);
  YAWT_h3_setting_set(&b, YAWT_H3_IDX_MAX_FIELD_SECTION_SIZE, 200);
  uint8_t pa[256], pb[256];
  size_t la = settings_payload(&a, pa, sizeof(pa));
  size_t lb = settings_payload(&b, pb, sizeof(pb));

  uint8_t buf[IO_BUF];
  size_t n = encode_frame(buf, YAWT_H3_FRAME_SETTINGS, pa, la);
  n += encode_frame(buf + n, YAWT_H3_FRAME_SETTINGS, pb, lb);

  size_t cursor = 0;
  TEST_ASSERT_EQUAL(YAWT_H3_OK, h3_test_feed(s, buf, n, 0, 0, &cursor));
  size_t after_first = cursor;
  TEST_ASSERT_GREATER_THAN(0, after_first);

  TEST_ASSERT_EQUAL(YAWT_H3_OK, h3_test_parse_next(s, &cursor));
  H3TestView v;
  h3_test_view(s, &v);
  TEST_ASSERT_EQUAL_UINT64(YAWT_H3_FRAME_SETTINGS, v.frame_type);
  TEST_ASSERT_EQUAL_UINT64(lb, v.payload_len);
  YAWT_H3_Settings_t out = {0};
  decode_settings(v.payload, v.payload_len, &out);
  TEST_ASSERT_EQUAL_UINT64(200, out.vals[YAWT_H3_IDX_MAX_FIELD_SECTION_SIZE]);

  TEST_ASSERT_EQUAL(YAWT_H3_ERR_INCOMPLETE,
                    h3_test_parse_next(s, &cursor));
  h3_test_stream_free(s);
}

void test_h3_register(void) {
  RUN_TEST(test_settings_frame_on_bidi_stream);
  RUN_TEST(test_settings_out_of_order_chunks);
  RUN_TEST(test_settings_frame_header_only);
  RUN_TEST(test_single_chunk_multiple_frames);
  RUN_TEST(test_frame_split_across_two_chunks);
  RUN_TEST(test_incomplete_frame_state);
  RUN_TEST(test_data_frame_no_buffering);
  RUN_TEST(test_headers_frame_split_across_chunks);
  RUN_TEST(test_stream_types);
  RUN_TEST(test_h3_parse_frame_null_params);
  RUN_TEST(test_headers_frame_with_payload);
  RUN_TEST(test_oversized_headers_frame);
  RUN_TEST(test_cursor_advancement);
}

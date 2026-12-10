#include "unity.h"
#include <string.h>
#include "qpack.h"
#include "test_qpack_prefix_int.h"

typedef struct {
  const char *name;
  uint8_t bytes[12];
  size_t len;
  uint8_t offset_bits;
  YAWT_QPACK_Error_t err;
  uint64_t value;
  uint64_t consumed;
  bool check_consumed;
} DecodeCase;

static const DecodeCase decode_cases[] = {
  {"zero",              {0x00}, 1, 0, YAWT_QPACK_OK, 0, 1, true},
  {"small",             {0x42}, 1, 0, YAWT_QPACK_OK, 0x42, 1, true},
  {"max-in-prefix",     {0xFE}, 1, 0, YAWT_QPACK_OK, 254, 1, true},
  {"continuation",      {0xFF, 0x00}, 2, 0, YAWT_QPACK_OK, 255, 2, true},
  {"multi-continuation",{0xFF, 0x80, 0x01}, 3, 0, YAWT_QPACK_OK, 383, 3, true},
  {"prefix-6-fits",     {0x3E}, 1, 2, YAWT_QPACK_OK, 62, 1, true},
  {"prefix-6-cont",     {0x3F, 0x00}, 2, 2, YAWT_QPACK_OK, 63, 2, true},
  {"prefix-3-fits",     {0xE6}, 1, 5, YAWT_QPACK_OK, 6, 1, true},
  {"prefix-3-cont",     {0x67, 0x00}, 2, 5, YAWT_QPACK_OK, 7, 2, true},
  {"invalid-offset-8",  {0x00}, 1, 8, YAWT_QPACK_ERR_INVALID_PARAM, 0, 0, false},
  {"invalid-offset-9",  {0x00}, 1, 9, YAWT_QPACK_ERR_INVALID_PARAM, 0, 0, false},
  {"short-no-cont",     {0xFF}, 1, 0, YAWT_QPACK_ERR_SHORT_BUFFER, 0, 0, false},
  {"short-mid-cont",    {0xFF, 0x80}, 2, 0, YAWT_QPACK_ERR_SHORT_BUFFER, 0, 0, false},
  {"overflow",          {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                         0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01},
                        12, 0, YAWT_QPACK_OK, UINT64_MAX, 0, false},
};

typedef struct {
  const char *name;
  uint8_t initial;
  size_t capacity;
  uint8_t offset_bits;
  uint64_t value;
  YAWT_QPACK_Error_t err;
  uint8_t expected[4];
  size_t expected_len;
  uint64_t consumed;
} EncodeCase;

static const EncodeCase encode_cases[] = {
  {"small",                0xFF, 16, 0, 42,  YAWT_QPACK_OK, {0x2A}, 1, 1},
  {"prefix-6",             0x00, 16, 2, 10,  YAWT_QPACK_OK, {0x0A}, 1, 1},
  {"prefix-3",             0x00, 16, 5, 5,   YAWT_QPACK_OK, {0x05}, 1, 1},
  {"large",                0xFF, 16, 0, 255, YAWT_QPACK_OK, {0xFF, 0x00}, 2, 2},
  {"multi-byte",           0xFF, 16, 0, 383, YAWT_QPACK_OK, {0xFF, 0x80, 0x01}, 3, 3},
  {"short-buffer",         0xFF, 1,  0, 255, YAWT_QPACK_ERR_SHORT_BUFFER, {0}, 0, 0},
  {"preserve-high-n6",     0xC0, 16, 2, 10,  YAWT_QPACK_OK, {0xCA}, 1, 1},
  {"preserve-high-n3",     0xE0, 16, 5, 5,   YAWT_QPACK_OK, {0xE5}, 1, 1},
  {"preserve-high-n4",     0xF0, 16, 4, 0,   YAWT_QPACK_OK, {0xF0}, 1, 1},
  {"preserve-cont-high-n3",0xE0, 16, 5, 8,   YAWT_QPACK_OK, {0xE7, 0x01}, 2, 2},
  {"preserve-cont-high-n6",0xC0, 16, 2, 64,  YAWT_QPACK_OK, {0xFF, 0x01}, 2, 2},
};

static void test_qpack_decode_table(void) {
  for (size_t i = 0; i < sizeof(decode_cases) / sizeof(decode_cases[0]); i++) {
    const DecodeCase *c = &decode_cases[i];
    uint64_t value = 0, consumed = 0;
    YAWT_QPACK_Error_t rc =
        YAWT_H3_QPACK_decode_prefix_int(c->bytes, c->len, c->offset_bits,
                                        &value, &consumed);
    TEST_ASSERT_EQUAL_MESSAGE(c->err, rc, c->name);
    if (c->err == YAWT_QPACK_OK) {
      TEST_ASSERT_EQUAL_UINT64_MESSAGE(c->value, value, c->name);
      if (c->check_consumed) {
        TEST_ASSERT_EQUAL_UINT64_MESSAGE(c->consumed, consumed, c->name);
      }
    }
  }
}

static void test_qpack_encode_table(void) {
  for (size_t i = 0; i < sizeof(encode_cases) / sizeof(encode_cases[0]); i++) {
    const EncodeCase *c = &encode_cases[i];
    uint8_t buf[16];
    memset(buf, 0, sizeof(buf));
    buf[0] = c->initial;

    uint64_t consumed = 0;
    YAWT_QPACK_Error_t rc =
        YAWT_H3_QPACK_encode_prefix_int(buf, c->capacity, c->offset_bits,
                                        c->value, &consumed);
    TEST_ASSERT_EQUAL_MESSAGE(c->err, rc, c->name);
    if (c->err == YAWT_QPACK_OK) {
      TEST_ASSERT_EQUAL_UINT64_MESSAGE(c->consumed, consumed, c->name);
      TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(c->expected, buf, c->expected_len,
                                            c->name);
    }
  }
}

static void roundtrip(uint8_t offset_bits, uint64_t value) {
  uint8_t buf[16];
  memset(buf, 0, sizeof(buf));
  buf[0] = 0xFF;

  uint64_t consumed = 0;
  TEST_ASSERT_EQUAL(YAWT_QPACK_OK,
                    YAWT_H3_QPACK_encode_prefix_int(buf, sizeof(buf),
                                                    offset_bits, value,
                                                    &consumed));

  uint64_t decoded = 0, bytes = 0;
  TEST_ASSERT_EQUAL(YAWT_QPACK_OK,
                    YAWT_H3_QPACK_decode_prefix_int(buf, sizeof(buf),
                                                    offset_bits, &decoded,
                                                    &bytes));
  TEST_ASSERT_EQUAL_UINT64(value, decoded);
  TEST_ASSERT_EQUAL_UINT64(consumed, bytes);
}

static void test_qpack_roundtrip_ranges(void) {
  static const uint8_t prefixes[] = {0, 2, 5};
  for (size_t p = 0; p < sizeof(prefixes) / sizeof(prefixes[0]); p++) {
    for (uint64_t v = 0; v < 200; v++) {
      roundtrip(prefixes[p], v);
    }
  }

  static const uint64_t large[] = {
    254, 255, 256, 383, 511, 16383, 16384, 32767, 100000, 1000000,
  };
  for (size_t i = 0; i < sizeof(large) / sizeof(large[0]); i++) {
    roundtrip(0, large[i]);
  }
  roundtrip(0, UINT64_MAX);
}

void test_qpack_prefix_int_register(void) {
  RUN_TEST(test_qpack_decode_table);
  RUN_TEST(test_qpack_encode_table);
  RUN_TEST(test_qpack_roundtrip_ranges);
}

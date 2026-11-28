#include "unity.h"
#include "quic.h"
#include "test_ack_range.h"

static void parse_ack(uint8_t *buf, size_t len, YAWT_Q_ReadCursor_t *rc, YAWT_Q_Frame_t *out) {
  rc->data = buf;
  rc->len = len;
  rc->cursor = 0;
  rc->err = YAWT_Q_OK;
  YAWT_q_parse_frame(rc, YAWT_Q_PKT_TYPE_1RTT, out);
}

// largest=5, first_range=0, no extra ranges. Acks only PN 5.
void test_ack_range_valid_single(void) {
  uint8_t buf[] = {0x02, 0x05, 0x00, 0x00, 0x00};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse_ack(buf, sizeof(buf), &rc, &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_OK, rc.err);
  TEST_ASSERT_EQUAL(YAWT_Q_FRAME_ACK, frame.type);
  TEST_ASSERT_EQUAL_UINT64(5, frame.ack.largest_ack);
  TEST_ASSERT_EQUAL_UINT64(0, frame.ack.first_ack_range);
}

// largest=5, first_range=5. Smallest PN is 0; that is legal.
void test_ack_range_valid_down_to_zero(void) {
  uint8_t buf[] = {0x02, 0x05, 0x00, 0x00, 0x05};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse_ack(buf, sizeof(buf), &rc, &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_OK, rc.err);
  TEST_ASSERT_EQUAL_UINT64(5, frame.ack.largest_ack);
  TEST_ASSERT_EQUAL_UINT64(5, frame.ack.first_ack_range);
}

// Rust vector: largest=3, first_range=4. 3-4 underflows.
void test_ack_range_first_underflow(void) {
  uint8_t buf[] = {0x02, 0x03, 0x00, 0x00, 0x04};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse_ack(buf, sizeof(buf), &rc, &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_FRAME_ENCODING_ERROR, rc.err);
}

// Rust vector: largest=5, first=0, one range gap=4 len=0. 5-4-2 underflows.
void test_ack_range_extra_underflow(void) {
  uint8_t buf[] = {0x02, 0x05, 0x00, 0x01, 0x00, 0x04, 0x00};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse_ack(buf, sizeof(buf), &rc, &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_FRAME_ENCODING_ERROR, rc.err);
}

void test_ack_range_register(void) {
  RUN_TEST(test_ack_range_valid_single);
  RUN_TEST(test_ack_range_valid_down_to_zero);
  RUN_TEST(test_ack_range_first_underflow);
  RUN_TEST(test_ack_range_extra_underflow);
}

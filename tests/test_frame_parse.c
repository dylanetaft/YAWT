#include "unity.h"
#include "quic.h"
#include "test_frame_parse.h"

// Frames that used to fall into the parser's default: branch and be rejected as
// an invalid packet, which closes the connection. C_BUGS_ADDRESSED.md #1.

static void parse(YAWT_Q_ReadCursor_t *rc, uint8_t *buf, size_t len, YAWT_Q_Frame_t *out) {
  rc->data = buf;
  rc->len = len;
  rc->cursor = 0;
  rc->err = YAWT_Q_OK;
  YAWT_q_parse_frame(rc, YAWT_Q_PKT_TYPE_1RTT, out);
}

// ACK_ECN: 0x03, largest=10, delay=0, one range (gap=2, len=1), counts 1/2/3.
void test_frame_ack_ecn_valid(void) {
  uint8_t buf[] = {0x03, 0x0a, 0x00, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x03};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_OK, rc.err);
  TEST_ASSERT_EQUAL(YAWT_Q_FRAME_ACK_ECN, frame.type);
  TEST_ASSERT_EQUAL_UINT64(10, frame.ack_ecn.ack.largest_ack);
  TEST_ASSERT_EQUAL_UINT64(1, frame.ack_ecn.ack.ack_range_count);
  TEST_ASSERT_EQUAL_UINT64(0, frame.ack_ecn.ack.first_ack_range);
  TEST_ASSERT_NOT_NULL(frame.ack_ecn.ack.ranges);
  TEST_ASSERT_EQUAL_UINT64(1, frame.ack_ecn.ect0_count);
  TEST_ASSERT_EQUAL_UINT64(2, frame.ack_ecn.ect1_count);
  TEST_ASSERT_EQUAL_UINT64(3, frame.ack_ecn.ecn_ce_count);
  // The counts are consumed, not left for the next frame to misread.
  TEST_ASSERT_EQUAL_INT(sizeof(buf), (int)rc.cursor);
}

// The RFC 9000 §19.3.1 underflow guard must apply to ACK_ECN as well as ACK.
// Same bytes as test_ack_range_extra_underflow, but with type 0x03.
void test_frame_ack_ecn_range_underflow(void) {
  uint8_t buf[] = {0x03, 0x05, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_FRAME_ENCODING_ERROR, rc.err);
}

// A truncated ECN count is a short buffer, not a silently accepted frame.
void test_frame_ack_ecn_truncated_counts(void) {
  uint8_t buf[] = {0x03, 0x0a, 0x00, 0x00, 0x00, 0x01, 0x02};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_SHORT_BUFFER, rc.err);
}

// Regression for the real interop shape: ACK_ECN followed by another frame in
// the same packet. If the counts were not skipped, PING parses as garbage.
void test_frame_ack_ecn_then_ping(void) {
  uint8_t buf[] = {0x03, 0x05, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x01};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_OK, rc.err);
  TEST_ASSERT_EQUAL(YAWT_Q_FRAME_ACK_ECN, frame.type);
  TEST_ASSERT_EQUAL_INT(8, (int)rc.cursor);
  YAWT_q_parse_frame(&rc, YAWT_Q_PKT_TYPE_1RTT, &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_OK, rc.err);
  TEST_ASSERT_EQUAL(YAWT_Q_FRAME_PING, frame.type);
}

// NEW_TOKEN (§19.7): length then opaque token.
void test_frame_new_token_valid(void) {
  uint8_t buf[] = {0x07, 0x04, 't', 'o', 'k', 'n'};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_OK, rc.err);
  TEST_ASSERT_EQUAL(YAWT_Q_FRAME_NEW_TOKEN, frame.type);
  TEST_ASSERT_EQUAL_UINT64(4, frame.new_token.token_len);
  TEST_ASSERT_EQUAL_PTR(buf + 2, frame.new_token.token);
  TEST_ASSERT_EQUAL_INT(sizeof(buf), (int)rc.cursor);
}

// RFC 9000 §19.7: an empty Token field MUST be FRAME_ENCODING_ERROR.
void test_frame_new_token_empty(void) {
  uint8_t buf[] = {0x07, 0x00};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_FRAME_ENCODING_ERROR, rc.err);
}

void test_frame_new_token_overlong(void) {
  uint8_t buf[] = {0x07, 0x0a, 0x01, 0x02};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_SHORT_BUFFER, rc.err);
}

// STREAMS_BLOCKED: 0x16 bidi, 0x17 uni, both kept distinct on the wire.
void test_frame_streams_blocked_bidi(void) {
  uint8_t buf[] = {0x16, 0x10};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_OK, rc.err);
  TEST_ASSERT_EQUAL(YAWT_Q_FRAME_STREAMS_BLOCKED_BIDI, frame.type);
  TEST_ASSERT_EQUAL_UINT64(16, frame.streams_blocked.max_streams);
}

void test_frame_streams_blocked_uni(void) {
  uint8_t buf[] = {0x17, 0x40, 0x80};  // two-byte varint, 128
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_OK, rc.err);
  TEST_ASSERT_EQUAL(YAWT_Q_FRAME_STREAMS_BLOCKED_UNI, frame.type);
  TEST_ASSERT_EQUAL_UINT64(128, frame.streams_blocked.max_streams);
}

void test_frame_retire_connection_id(void) {
  uint8_t buf[] = {0x19, 0x03};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_OK, rc.err);
  TEST_ASSERT_EQUAL(YAWT_Q_FRAME_RETIRE_CONNECTION_ID, frame.type);
  TEST_ASSERT_EQUAL_UINT64(3, frame.retire_connection_id.seq_num);
}

// A frame type we do not know stays an error: frames are not length-delimited,
// so nothing after one can be located. RFC 9000 §12.4 fixes the code as
// FRAME_ENCODING_ERROR, and §19.19 wants the offending type reported, so the
// numeric value must survive the failed parse.
void test_frame_unknown_is_frame_encoding_error(void) {
  uint8_t buf[] = {0x3f, 0x01, 0x02};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_FRAME_ENCODING_ERROR, rc.err);
  TEST_ASSERT_EQUAL_UINT64(0x3f, frame.type);
}

// §12.4 makes a non-minimal frame-type encoding a MAY PROTOCOL_VIOLATION, which
// YAWT does not take, so the two-byte encoding of 0x3f decodes to the same
// unknown type and reaches the same error through the same path.
void test_frame_unknown_overlong_type(void) {
  uint8_t buf[] = {0x40, 0x3f, 0x01};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_FRAME_ENCODING_ERROR, rc.err);
  TEST_ASSERT_EQUAL_UINT64(0x3f, frame.type);
}

// Truncated type varint: no numeric type is ever read, so out->type stays 0 —
// the value §19.19 prescribes when the frame type cannot be determined.
void test_frame_unknown_type_varint_unreadable(void) {
  uint8_t buf[] = {0x40};  // start of a two-byte varint, then nothing
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_SHORT_BUFFER, rc.err);
  TEST_ASSERT_EQUAL_UINT64(0, frame.type);
}

// NEW_CONNECTION_ID (§19.15): 0x18, seq, retire_prior_to, len, CID, 16-byte
// reset token. The parser accepts the frame (it was dropped on #1), and #9
// splits its length checks: an over-long CID is an illegal VALUE (§5.1) and
// must be distinguishable from a truncated body, because con_rx closes on it.
void test_frame_new_cid_valid(void) {
  uint8_t buf[2 + 1 + 1 + 20 + 16] = {0x18, 0x01, 0x00, 20};
  for (int i = 0; i < 20; i++) buf[4 + i] = (uint8_t)i;
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_OK, rc.err);
  TEST_ASSERT_EQUAL(YAWT_Q_FRAME_NEW_CONNECTION_ID, frame.type);
  TEST_ASSERT_EQUAL_UINT64(1, frame.new_connection_id.seq_num);
  TEST_ASSERT_EQUAL_UINT8(20, frame.new_connection_id.cid.len);
  TEST_ASSERT_EQUAL_INT(sizeof(buf), (int)rc.cursor);
}

void test_frame_new_cid_overlong(void) {
  /* len 21 > RFC 9000 §5.1 max: a value error, not a short buffer. */
  uint8_t buf[2 + 1 + 1 + 21 + 16];
  memset(buf, 0, sizeof(buf));
  buf[0] = 0x18; buf[1] = 0x01; buf[2] = 0x00; buf[3] = 21;
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_CID_TOO_LONG, rc.err);
}

void test_frame_new_cid_truncated(void) {
  /* Claims an 18-byte CID + token but the buffer ends early: still SHORT_BUFFER,
   * the distinction from test_frame_new_cid_overlong is the point. */
  uint8_t buf[] = {0x18, 0x01, 0x00, 18, 0x01, 0x02, 0x03};
  YAWT_Q_ReadCursor_t rc;
  YAWT_Q_Frame_t frame;
  parse(&rc, buf, sizeof(buf), &frame);
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_SHORT_BUFFER, rc.err);
}

void test_frame_parse_register(void) {
  RUN_TEST(test_frame_ack_ecn_valid);
  RUN_TEST(test_frame_ack_ecn_range_underflow);
  RUN_TEST(test_frame_ack_ecn_truncated_counts);
  RUN_TEST(test_frame_ack_ecn_then_ping);
  RUN_TEST(test_frame_new_token_valid);
  RUN_TEST(test_frame_new_token_empty);
  RUN_TEST(test_frame_new_token_overlong);
  RUN_TEST(test_frame_streams_blocked_bidi);
  RUN_TEST(test_frame_streams_blocked_uni);
  RUN_TEST(test_frame_retire_connection_id);
  RUN_TEST(test_frame_new_cid_valid);
  RUN_TEST(test_frame_new_cid_overlong);
  RUN_TEST(test_frame_new_cid_truncated);
  RUN_TEST(test_frame_unknown_is_frame_encoding_error);
  RUN_TEST(test_frame_unknown_overlong_type);
  RUN_TEST(test_frame_unknown_type_varint_unreadable);
}

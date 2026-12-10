#include "unity.h"
#include "quic.h"
#include "quic_view.h"
#include "test_cid.h"

// RFC 9000 §5.1 caps a Connection ID at 20 bytes. Over-long CIDs are
// rejected without mutating the destination.

static uint8_t g_src[32];

static void test_cid_set_accepts_max_len(void) {
  for (int i = 0; i < 32; i++) g_src[i] = (uint8_t)i;
  YAWT_Q_Cid_t dst;
  memset(&dst, 0, sizeof(dst));
  TEST_ASSERT_EQUAL(YAWT_Q_OK, YAWT_q_cid_set(&dst, g_src, 20));
  TEST_ASSERT_EQUAL_UINT8(20, dst.len);
  TEST_ASSERT_EQUAL_MEMORY(g_src, dst.id, 20);
}

static void test_cid_set_accepts_zero_len(void) {
  /* A zero-length CID is legal pre-handshake (§5.1.1); only >20 is rejected. */
  YAWT_Q_Cid_t dst;
  memset(&dst, 0, sizeof(dst));
  TEST_ASSERT_EQUAL(YAWT_Q_OK, YAWT_q_cid_set(&dst, g_src, 0));
  TEST_ASSERT_EQUAL_UINT8(0, dst.len);
}

static void test_cid_set_rejects_overlong(void) {
  YAWT_Q_Cid_t dst;
  memset(&dst, 0xA5, sizeof(dst));   /* poison: a rejected set must not write */
  /* len 21 lies about the bytes: copying it would read g_src past id[]. */
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_CID_TOO_LONG, YAWT_q_cid_set(&dst, g_src, 21));
  TEST_ASSERT_EQUAL_UINT8(0xA5, dst.len);
  TEST_ASSERT_EQUAL_UINT8(0xA5, dst.id[0]);
}

static void test_update_peer_cid_rejects_without_mutating(void) {
  YAWT_Q_Context_t *con = test_con_new_raw();
  TEST_ASSERT_NOT_NULL(con);
  TEST_ASSERT_EQUAL(YAWT_Q_OK, test_con_set_peer_cid(con, (const uint8_t *)"abcd", 4));

  YAWT_Q_Cid_t big;
  big.len = 21;
  memset(big.id, 0x77, sizeof(big.id));
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_CID_TOO_LONG, YAWT_q_con_update_peer_cid(con, &big));

  TestConView view;
  test_con_view(con, &view);
  TEST_ASSERT_EQUAL_UINT8(4, view.peer_cid.len);          /* untouched */
  TEST_ASSERT_EQUAL_MEMORY("abcd", view.peer_cid.id, 4);

  /* NULL and zero-length stay INVALID_PARAM, as before. */
  YAWT_Q_Cid_t empty;
  empty.len = 0;
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_INVALID_PARAM, YAWT_q_con_update_peer_cid(con, &empty));
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_INVALID_PARAM, YAWT_q_con_update_peer_cid(con, NULL));
  TEST_ASSERT_EQUAL(YAWT_Q_ERR_INVALID_PARAM, YAWT_q_con_update_peer_cid(NULL, &big));

  /* And a legal 20-byte CID still lands. */
  YAWT_Q_Cid_t ok;
  ok.len = 20;
  memset(ok.id, 0x11, sizeof(ok.id));
  TEST_ASSERT_EQUAL(YAWT_Q_OK, YAWT_q_con_update_peer_cid(con, &ok));
  test_con_view(con, &view);
  TEST_ASSERT_EQUAL_UINT8(20, view.peer_cid.len);
  TEST_ASSERT_EQUAL_UINT8(0x11, view.peer_cid.id[19]);

  test_con_free_raw(&con);
}

static void test_con_create_rejects_overlong(void) {
  /* The public create path is guarded before any allocation (the guard is
   * what makes the cid_set calls inside infallible). */
  YAWT_Q_Con_Create_Info_t info;
  memset(&info, 0, sizeof(info));
  info.peer_cid.len = 21;
  TEST_ASSERT_NULL(YAWT_q_con_create(&info, 0.0));

  memset(&info, 0, sizeof(info));
  info.original_dcid.len = 21;
  TEST_ASSERT_NULL(YAWT_q_con_create(&info, 0.0));
}

void test_cid_register(void) {
  RUN_TEST(test_cid_set_accepts_max_len);
  RUN_TEST(test_cid_set_accepts_zero_len);
  RUN_TEST(test_cid_set_rejects_overlong);
  RUN_TEST(test_update_peer_cid_rejects_without_mutating);
  RUN_TEST(test_con_create_rejects_overlong);
}

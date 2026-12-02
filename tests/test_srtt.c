#include "unity.h"
#include "quic.h"
#include "impl/quic_types.h"
#include "test_srtt.h"
#include <stdlib.h>
#include <string.h>

/* Unity in this build has no double asserts. Compare in the test. */
static void assert_close(double got, double want) {
    double d = got - want;
    if (d < 0) d = -d;
    TEST_ASSERT_TRUE(d < 1e-9);
}

static YAWT_Q_Context_t *fresh(void) {
    return calloc(1, sizeof(YAWT_Q_Context_t));
}

static void frame_at(YAWT_Q_WireFrame_t *f, double sent, YAWT_Q_Frame_Type_t type) {
    memset(f, 0, sizeof(*f));
    f->type = type;
    f->last_sent = sent;
}

/* 0 means no estimate, so the sample stands. */
void test_srtt_first_sample_is_the_value(void) {
    YAWT_Q_Context_t *con = fresh();
    YAWT_Q_WireFrame_t f;
    frame_at(&f, 1.0, YAWT_Q_FRAME_PING);
    YAWT_q_srtt_update(con, 0, 1, &f, 1.04);
    assert_close(con->smoothed_rtt, 0.04);
    TEST_ASSERT_EQUAL_UINT64(1, con->largest_acked[0]);
    free(con);
}

/* Interval 0.080 against a stored 0.040: 0.040 * 7/8 + 0.080 * 1/8 = 0.045 */
void test_srtt_blends_seven_eighths(void) {
    YAWT_Q_Context_t *con = fresh();
    YAWT_Q_WireFrame_t f;
    con->smoothed_rtt = 0.040;
    con->largest_acked[0] = 1;
    frame_at(&f, 1.0, YAWT_Q_FRAME_PING);
    YAWT_q_srtt_update(con, 0, 2, &f, 1.080);
    assert_close(con->smoothed_rtt, 0.045);
    free(con);
}

/* A zero interval against no estimate stays 0. Against a stored value it still blends. */
void test_srtt_zero_interval(void) {
    YAWT_Q_Context_t *con = fresh();
    YAWT_Q_WireFrame_t f;
    frame_at(&f, 5.0, YAWT_Q_FRAME_PING);
    YAWT_q_srtt_update(con, 0, 3, &f, 5.0);
    TEST_ASSERT_TRUE(con->smoothed_rtt == 0.0);
    TEST_ASSERT_EQUAL_UINT64(3, con->largest_acked[0]);

    con->smoothed_rtt = 0.040;
    YAWT_q_srtt_update(con, 0, 4, &f, 5.0);
    assert_close(con->smoothed_rtt, 0.035);
    free(con);
}

/* The stored largest starts at 0, so PN 0 is skipped. The next one is not. */
void test_srtt_pn_zero_is_skipped(void) {
    YAWT_Q_Context_t *con = fresh();
    YAWT_Q_WireFrame_t f;
    frame_at(&f, 1.0, YAWT_Q_FRAME_PING);
    YAWT_q_srtt_update(con, 0, 0, &f, 1.04);
    TEST_ASSERT_TRUE(con->smoothed_rtt == 0.0);
    TEST_ASSERT_EQUAL_UINT64(0, con->largest_acked[0]);

    YAWT_q_srtt_update(con, 0, 1, &f, 1.02);
    assert_close(con->smoothed_rtt, 0.02);
    free(con);
}

/* A repeat or a reorder of the largest produces no sample. */
void test_srtt_no_sample_when_largest_does_not_advance(void) {
    YAWT_Q_Context_t *con = fresh();
    YAWT_Q_WireFrame_t f;
    con->smoothed_rtt = 0.040;
    con->largest_acked[0] = 10;
    frame_at(&f, 1.0, YAWT_Q_FRAME_PING);
    YAWT_q_srtt_update(con, 0, 10, &f, 1.04);
    YAWT_q_srtt_update(con, 0, 9, &f, 1.04);
    TEST_ASSERT_TRUE(con->smoothed_rtt == 0.040);
    TEST_ASSERT_EQUAL_UINT64(10, con->largest_acked[0]);
    free(con);
}

/* A clock step backwards is not a sample. The largest is still recorded. */
void test_srtt_no_sample_on_backwards_clock(void) {
    YAWT_Q_Context_t *con = fresh();
    YAWT_Q_WireFrame_t f;
    con->smoothed_rtt = 0.040;
    frame_at(&f, 2.0, YAWT_Q_FRAME_PING);
    YAWT_q_srtt_update(con, 0, 4, &f, 1.9);
    TEST_ASSERT_TRUE(con->smoothed_rtt == 0.040);
    TEST_ASSERT_EQUAL_UINT64(4, con->largest_acked[0]);
    free(con);
}

/* A close frame, or no frame, is not a sample. The largest is still recorded. */
void test_srtt_close_does_not_sample(void) {
    YAWT_Q_Context_t *con = fresh();
    YAWT_Q_WireFrame_t f;
    frame_at(&f, 1.0, YAWT_Q_FRAME_CONNECTION_CLOSE);
    YAWT_q_srtt_update(con, 0, 5, &f, 1.04);
    TEST_ASSERT_TRUE(con->smoothed_rtt == 0.0);
    TEST_ASSERT_EQUAL_UINT64(5, con->largest_acked[0]);

    YAWT_q_srtt_update(con, 0, 6, NULL, 1.04);
    TEST_ASSERT_TRUE(con->smoothed_rtt == 0.0);
    TEST_ASSERT_EQUAL_UINT64(6, con->largest_acked[0]);
    free(con);
}

void test_srtt_register(void) {
    RUN_TEST(test_srtt_first_sample_is_the_value);
    RUN_TEST(test_srtt_blends_seven_eighths);
    RUN_TEST(test_srtt_zero_interval);
    RUN_TEST(test_srtt_pn_zero_is_skipped);
    RUN_TEST(test_srtt_no_sample_when_largest_does_not_advance);
    RUN_TEST(test_srtt_no_sample_on_backwards_clock);
    RUN_TEST(test_srtt_close_does_not_sample);
}

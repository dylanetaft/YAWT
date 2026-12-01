#include "unity.h"
#include "quic.h"
#include "test_spin.h"

/* Server reflects whatever arrived. */
void test_spin_server_copies(void) {
    TEST_ASSERT_EQUAL_UINT8(0, YAWT_q_spin_on_rx(YAWT_Q_ROLE_SERVER, 0));
    TEST_ASSERT_EQUAL_UINT8(1, YAWT_q_spin_on_rx(YAWT_Q_ROLE_SERVER, 1));
}

/* Client spins: the stored value is the inverse of the received bit. */
void test_spin_client_inverts(void) {
    TEST_ASSERT_EQUAL_UINT8(1, YAWT_q_spin_on_rx(YAWT_Q_ROLE_CLIENT, 0));
    TEST_ASSERT_EQUAL_UINT8(0, YAWT_q_spin_on_rx(YAWT_Q_ROLE_CLIENT, 1));
}

/* Only the low bit counts. A peer that sets other bits does not leak into the value we send. */
void test_spin_masks_to_one_bit(void) {
    TEST_ASSERT_EQUAL_UINT8(1, YAWT_q_spin_on_rx(YAWT_Q_ROLE_SERVER, 0x21));
    TEST_ASSERT_EQUAL_UINT8(0, YAWT_q_spin_on_rx(YAWT_Q_ROLE_CLIENT, 0x21));
}

void test_spin_register(void) {
    RUN_TEST(test_spin_server_copies);
    RUN_TEST(test_spin_client_inverts);
    RUN_TEST(test_spin_masks_to_one_bit);
}

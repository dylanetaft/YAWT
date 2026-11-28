#include "unity.h"
#include "quic.h"
#include "test_pn_window.h"

// Convenience: a fresh, zero-initialized window is [base=0, 0..127].
#define WIN_DECL() uint64_t a = 0, b = 0, base = 0
#define CHK(pn)    YAWT_q_pn_duplicate_window_check(&a, &b, &base, (pn))

// First packet (PN 0) is fresh; a repeat is a duplicate.
void test_pn_window_first_and_duplicate(void) {
    WIN_DECL();
    TEST_ASSERT_FALSE(CHK(0));   // fresh
    TEST_ASSERT_TRUE(CHK(0));    // duplicate
}

// In-order run: every PN fresh once, duplicate on repeat.
void test_pn_window_in_order(void) {
    WIN_DECL();
    for (uint64_t pn = 0; pn < 100; pn++) {
        TEST_ASSERT_FALSE(CHK(pn));
        TEST_ASSERT_TRUE(CHK(pn));
    }
}

// A reordered PN below the high-water but within the 128-window is accepted once,
// then rejected as a duplicate.
void test_pn_window_reorder_within_window(void) {
    WIN_DECL();
    TEST_ASSERT_FALSE(CHK(10));  // jump ahead; window still covers [0,127]
    TEST_ASSERT_FALSE(CHK(3));   // reordered, never seen -> fresh
    TEST_ASSERT_TRUE(CHK(3));    // now a duplicate
    TEST_ASSERT_TRUE(CHK(10));   // still a duplicate
}

// A PN that has fallen below the window (too old) is discarded.
void test_pn_window_too_old(void) {
    WIN_DECL();
    TEST_ASSERT_FALSE(CHK(300));       // re-anchors window forward
    TEST_ASSERT_TRUE(base > 0);        // base advanced
    TEST_ASSERT_TRUE(CHK(0));          // 0 is far below the window -> discard
    TEST_ASSERT_TRUE(CHK(base - 1));   // just below window low edge -> discard
}

// Straddling the A/B word boundary (bit 63 / bit 64) works.
void test_pn_window_word_boundary(void) {
    WIN_DECL();
    TEST_ASSERT_FALSE(CHK(63));   // last bit of A
    TEST_ASSERT_FALSE(CHK(64));   // first bit of B
    TEST_ASSERT_FALSE(CHK(127));  // last bit of B
    TEST_ASSERT_TRUE(CHK(63));
    TEST_ASSERT_TRUE(CHK(64));
    TEST_ASSERT_TRUE(CHK(127));
}

// A single-step slide (PN just past the window top) rolls B into A: PNs that were in
// B's range stay tracked as duplicates, and a reordered PN still inside the slid window
// is accepted.
void test_pn_window_single_slide(void) {
    WIN_DECL();
    TEST_ASSERT_FALSE(CHK(100));  // recorded in B (100 >= 64)
    TEST_ASSERT_FALSE(CHK(150));  // > base+127 -> slide by 64: base=64, A=oldB
    // 100 was in old B; after the roll it lives in A and must still read as a duplicate.
    TEST_ASSERT_TRUE(CHK(100));
    // 90 is within the slid window [64,191] and never seen -> fresh.
    TEST_ASSERT_FALSE(CHK(90));
    TEST_ASSERT_TRUE(CHK(90));
}

// A large forward jump re-anchors the window near the new PN with backward room, and
// still accepts a reordered PN just below it.
void test_pn_window_large_jump(void) {
    WIN_DECL();
    TEST_ASSERT_FALSE(CHK(10));
    TEST_ASSERT_FALSE(CHK(100000));       // huge jump -> re-anchor at base = pn-64
    TEST_ASSERT_EQUAL_UINT64(100000 - 64, base);
    TEST_ASSERT_TRUE(CHK(100000));        // duplicate
    TEST_ASSERT_FALSE(CHK(99999));        // reordered, within backward room -> fresh
    TEST_ASSERT_TRUE(CHK(99999));         // duplicate
    TEST_ASSERT_TRUE(CHK(10));            // long gone -> too old
}

// Reverse-order arrivals across the window are each accepted exactly once.
void test_pn_window_reverse_within_window(void) {
    WIN_DECL();
    // Seed the top so the whole [0,127] range is inside the window.
    TEST_ASSERT_FALSE(CHK(127));
    for (uint64_t pn = 127; pn-- > 0; ) {
        TEST_ASSERT_FALSE(CHK(pn));
        TEST_ASSERT_TRUE(CHK(pn));
    }
}

void test_pn_window_register(void) {
    RUN_TEST(test_pn_window_first_and_duplicate);
    RUN_TEST(test_pn_window_in_order);
    RUN_TEST(test_pn_window_reorder_within_window);
    RUN_TEST(test_pn_window_too_old);
    RUN_TEST(test_pn_window_word_boundary);
    RUN_TEST(test_pn_window_single_slide);
    RUN_TEST(test_pn_window_large_jump);
    RUN_TEST(test_pn_window_reverse_within_window);
}

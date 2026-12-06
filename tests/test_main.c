#include "unity.h"
#include "test_qpack_prefix_int.h"
#include "test_huffman.h"
#include "test_h3.h"
#include "test_qpack_literal_literal.h"
#include "test_pn_window.h"
#include "test_ack_range.h"
#include "test_frame_parse.h"
#include "test_cid.h"
#include "test_spin.h"
#include "test_retry.h"
#include "test_crypto_hp.h"
#include "test_transport_params.h"

void setUp(void) {}
void tearDown(void) {}

int main(void) {
    UNITY_BEGIN();

    test_qpack_prefix_int_register();
    test_huffman_register();
    test_h3_register();
    test_qpack_literal_literal_register();
    test_pn_window_register();
    test_ack_range_register();
    test_frame_parse_register();
    test_cid_register();
    test_spin_register();
    test_retry_register();
    test_crypto_hp_register();
    test_transport_params_register();

    return UNITY_END();
}

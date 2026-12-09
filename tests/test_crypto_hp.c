#include "unity.h"
#include <string.h>
#include "crypt.h"
#include "test_crypto_hp.h"

// RFC 9001 A.2: client Initial, AES-128-GCM header protection.
static void test_hp_mask_aes128(void) {
  static const uint8_t hp[16] = {
    0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10,
    0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2
  };
  static const uint8_t sample[16] = {
    0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8,
    0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b
  };
  static const uint8_t expected[5] = { 0x43, 0x7b, 0x9a, 0xec, 0x36 };

  uint8_t mask[5];
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_hp_mask(GNUTLS_CIPHER_AES_128_GCM,
                                                 hp, sizeof(hp), sample, mask));
  TEST_ASSERT_EQUAL_MEMORY(expected, mask, sizeof(expected));
}

// RFC 9001 A.5: ChaCha20-Poly1305 short header, sample counter + nonce.
static void test_hp_mask_chacha20(void) {
  static const uint8_t hp[32] = {
    0x25, 0xa2, 0x82, 0xb9, 0xe8, 0x2f, 0x06, 0xf2,
    0x1f, 0x48, 0x89, 0x17, 0xa4, 0xfc, 0x8f, 0x1b,
    0x73, 0x57, 0x36, 0x85, 0x60, 0x85, 0x97, 0xd0,
    0xef, 0xcb, 0x07, 0x6b, 0x0a, 0xb7, 0xa7, 0xa4
  };
  static const uint8_t sample[16] = {
    0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80,
    0x57, 0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb
  };
  static const uint8_t expected[5] = { 0xae, 0xfe, 0xfe, 0x7d, 0x03 };

  uint8_t mask[5];
  TEST_ASSERT_EQUAL_INT(0, YAWT_q_crypto_hp_mask(GNUTLS_CIPHER_CHACHA20_POLY1305,
                                                 hp, sizeof(hp), sample, mask));
  TEST_ASSERT_EQUAL_MEMORY(expected, mask, sizeof(expected));
}

// RFC 9001 §5.3 excludes AES-128-CCM-8; an unexpected AEAD must not silently
// fall back to AES-128 header protection.
static void test_hp_mask_rejects_unknown_aead(void) {
  uint8_t hp[32] = {0};
  uint8_t sample[16] = {0};
  uint8_t mask[5];

  TEST_ASSERT_TRUE(YAWT_q_crypto_hp_mask(GNUTLS_CIPHER_AES_128_CCM_8,
                                         hp, 16, sample, mask) < 0);
}

void test_crypto_hp_register(void) {
  RUN_TEST(test_hp_mask_aes128);
  RUN_TEST(test_hp_mask_chacha20);
  RUN_TEST(test_hp_mask_rejects_unknown_aead);
}

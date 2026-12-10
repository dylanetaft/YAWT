/**
 * @file net_util.h
 * @brief Test-only UDP socket, certificate, and monotonic-clock helpers.
 */

#pragma once
#include <netinet/in.h>

typedef struct {
  char dir[64];
  char cert[128];
  char key[128];
} TestCert;

int test_net_open_socket(struct sockaddr_in *sa);
int test_net_make_cert(const char *prefix, TestCert *out);
void test_net_cleanup_cert(TestCert *cert);

/* Monotonic seconds, the clock handed to con_rx/con_maintain. */
double test_now(void);

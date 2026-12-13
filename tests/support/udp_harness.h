/**
 * @file udp_harness.h
 * @brief Test-only in-process QUIC client/server over real UDP loopback.
 *
 * The library owns no sockets and no I/O thread, so integration tests have to
 * shuttle datagrams themselves. This module owns that plumbing: endpoint
 * lifecycle, the process-wide event handler, EVT_TX routing, and the
 * poll/recvfrom/con_rx/con_maintain pump. Tests keep their own observers,
 * predicates, and scenario bodies.
 *
 * One TestUdp may be active per process: the event handler is global.
 */

#pragma once
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/socket.h>

#include "crypt.h"
#include "net_util.h"
#include "quic.h"
#include "quic_connection.h"

#define TEST_UDP_MAX_SERVERS 4
#define TEST_UDP_MAX_PAIRS 4

typedef struct TestUdp TestUdp;
typedef struct TestUdpPair TestUdpPair;

typedef enum {
  TEST_UDP_EP_SERVER,
  TEST_UDP_EP_CLIENT,
} TestUdpEpKind;

/* endpoint_user_data points here, so EVT_TX routing needs no pair lookup. */
typedef struct {
  TestUdpEpKind kind;
  int fd;
  void *owner; /* TestUdpPair* for clients, TestUdpServer* for servers */
} TestUdpSock;

/* Called for every non-TX event after the harness has updated the pair's
 * con/srv_con/connected flags. Pointers inside param are transient, exactly
 * like the public event contract. */
typedef void (*TestUdpObserver)(TestUdpPair *pair, YAWT_Q_Context_t *con,
                                bool is_client, YAWT_Q_EventType_t evt,
                                YAWT_Q_EventParam_t param);

typedef struct TestUdpServer {
  TestUdpSock sock;
  struct sockaddr_in sa;
  YAWT_Q_Crypto_Cred_t *cred;
  YAWT_Q_Endpoint_t endpoint;
} TestUdpServer;

struct TestUdpPair {
  TestUdpSock sock;
  struct sockaddr_in cli_sa;
  YAWT_Q_Crypto_Cred_t *cred;
  YAWT_Q_Endpoint_t endpoint;
  TestUdpServer *srv;

  YAWT_Q_Context_t *con;     /* client; adopted on its first EVT_TX */
  YAWT_Q_Context_t *srv_con; /* server; adopted at EVT_CONNECTED */
  bool connected;
  bool srv_connected;

  int drop_large_tx;       /* drop the next N server TX packets > 1000 bytes */
  int hold_large_tx;       /* hold the next N server TX packets > 1000 bytes; each
                            * is released right after the following large TX */
  uint8_t held_tx[65535];
  size_t held_tx_len;
  struct sockaddr_storage held_tx_peer;
  socklen_t held_tx_peer_len;
  TestUdpObserver observe; /* optional */
  void *user;              /* test bookkeeping */
};

struct TestUdp {
  TestCert cert;
  TestUdpServer servers[TEST_UDP_MAX_SERVERS];
  size_t nservers;
  TestUdpPair pairs[TEST_UDP_MAX_PAIRS];
  size_t npairs;
  char error[256];
};

void test_udp_init(TestUdp *net, const TestCert *cert);
void test_udp_reset(TestUdp *net);
void test_udp_free(TestUdp *net);

TestUdpServer *test_udp_server_add(TestUdp *net);
TestUdpPair *test_udp_pair_add(TestUdp *net, TestUdpServer *srv,
                               const YAWT_Q_FlowControl_t *local_fc);

void test_udp_pump(TestUdp *net, double seconds, int (*done)(void));
bool test_udp_all_connected(const TestUdp *net);
const char *test_udp_error(const TestUdp *net);

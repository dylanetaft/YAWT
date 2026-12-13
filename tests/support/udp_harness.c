#include "udp_harness.h"

#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "err.h"
#include "quic_view.h"

#define TEST_UDP_RECV_MAX 2048

static TestUdp *_g_net;

static void _seterr(TestUdp *net, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(net->error, sizeof(net->error), fmt, ap);
  va_end(ap);
}

static TestUdpPair *_pair_for_con(TestUdp *net, YAWT_Q_Context_t *con) {
  for (size_t i = 0; i < net->npairs; i++) {
    TestUdpPair *p = &net->pairs[i];
    if (p->con == con || p->srv_con == con) return p;
  }
  return NULL;
}

static TestUdpPair *_pair_by_peer(TestUdp *net,
                                  const YAWT_Q_PeerAddr_t *peer) {
  if (!peer || !peer->addr || peer->len != sizeof(struct sockaddr_in))
    return NULL;
  const struct sockaddr_in *sa = (const struct sockaddr_in *)peer->addr;
  if (sa->sin_family != AF_INET) return NULL;
  for (size_t i = 0; i < net->npairs; i++) {
    TestUdpPair *p = &net->pairs[i];
    if (sa->sin_port == p->cli_sa.sin_port &&
        sa->sin_addr.s_addr == p->cli_sa.sin_addr.s_addr) {
      return p;
    }
  }
  return NULL;
}

/* Fallback for a client CONNECTED that somehow arrives before its first TX. */
static TestUdpPair *_first_unclaimed(TestUdp *net) {
  for (size_t i = 0; i < net->npairs; i++) {
    if (!net->pairs[i].con) return &net->pairs[i];
  }
  return NULL;
}

static void _on_event(YAWT_Q_Context_t *con, YAWT_Q_EventType_t evt,
                      YAWT_Q_EventParam_t param) {
  TestUdp *net = _g_net;
  if (!net) return;

  /* Every TX carries the endpoint that owns the connection, so the socket is
   * known without a pair lookup. Stateless Retry/INVALID_TOKEN (con == NULL)
   * takes the same path. */
  if (evt == YAWT_Q_EVT_TX) {
    TestUdpSock *s = (TestUdpSock *)param.P_EVT_TX.endpoint_user_data;
    if (!s || s->fd < 0 || !param.P_EVT_TX.peer) return;

    if (con && s->kind == TEST_UDP_EP_CLIENT) {
      TestUdpPair *p = (TestUdpPair *)s->owner;
      if (p && !p->con) p->con = con;
    }

    TestUdpPair *p = (s->kind == TEST_UDP_EP_SERVER)
                         ? _pair_by_peer(net, param.P_EVT_TX.peer)
                         : NULL;

    if (p && param.P_EVT_TX.len > 1000 && p->hold_large_tx > 0) {
      p->hold_large_tx--;
      p->held_tx_len = param.P_EVT_TX.len;
      memcpy(p->held_tx, param.P_EVT_TX.buf, param.P_EVT_TX.len);
      memcpy(&p->held_tx_peer, param.P_EVT_TX.peer->addr, param.P_EVT_TX.peer->len);
      p->held_tx_peer_len = (socklen_t)param.P_EVT_TX.peer->len;
      return;
    }

    if (p && p->drop_large_tx > 0 && param.P_EVT_TX.len > 1000) {
      p->drop_large_tx--;
      return;
    }

    sendto(s->fd, param.P_EVT_TX.buf, param.P_EVT_TX.len, 0,
           param.P_EVT_TX.peer->addr, param.P_EVT_TX.peer->len);

    /* A held datagram is released after the next large TX, so the receiver sees
     * a fresh packet number below its high-water and must reassemble. */
    if (p && p->held_tx_len > 0 && param.P_EVT_TX.len > 1000) {
      sendto(s->fd, p->held_tx, p->held_tx_len, 0,
             (struct sockaddr *)&p->held_tx_peer, p->held_tx_peer_len);
      p->held_tx_len = 0;
    }
    return;
  }

  if (!con) return;

  bool is_client = test_con_role(con) == YAWT_Q_ROLE_CLIENT;
  TestUdpPair *p = _pair_for_con(net, con);

  switch (evt) {
    case YAWT_Q_EVT_CONNECTED:
      if (is_client) {
        if (!p) p = _first_unclaimed(net);
        if (p) {
          p->con = con;
          p->connected = true;
        }
      } else {
        if (!p) p = _pair_by_peer(net, test_con_peer_addr(con));
        if (p) {
          p->srv_con = con;
          p->srv_connected = true;
        }
      }
      break;

    case YAWT_Q_EVT_CLOSE:
      if (p) {
        if (p->con == con) p->con = NULL;
        if (p->srv_con == con) p->srv_con = NULL;
      }
      break;

    default:
      /* Server events before CONNECTED: match by the client address. */
      if (!p && !is_client) p = _pair_by_peer(net, test_con_peer_addr(con));
      break;
  }

  if (p && p->observe) p->observe(p, con, is_client, evt, param);
}

void test_udp_init(TestUdp *net, const TestCert *cert) {
  if (!net) return;
  memset(net, 0, sizeof(*net));
  if (cert) net->cert = *cert;
  _g_net = net;
  YAWT_q_con_set_event_handler(_on_event);
}

void test_udp_reset(TestUdp *net) {
  if (!net) return;

  for (size_t i = 0; i < net->npairs; i++) {
    TestUdpPair *p = &net->pairs[i];
    /* test_con_free emits STREAM_CLOSE and CLOSE; those are teardown, not
     * test observations. Detach before freeing. */
    p->observe = NULL;
    if (p->con) test_con_free(&p->con);
    if (p->srv_con) test_con_free(&p->srv_con);
    if (p->cred) YAWT_q_crypto_cred_free(&p->cred);
    if (p->sock.fd >= 0) close(p->sock.fd);
  }
  for (size_t i = 0; i < net->nservers; i++) {
    TestUdpServer *s = &net->servers[i];
    if (s->cred) YAWT_q_crypto_cred_free(&s->cred);
    if (s->sock.fd >= 0) close(s->sock.fd);
  }

  memset(net->pairs, 0, sizeof(net->pairs));
  memset(net->servers, 0, sizeof(net->servers));
  net->npairs = 0;
  net->nservers = 0;
}

void test_udp_free(TestUdp *net) {
  if (!net) return;
  test_udp_reset(net);
  if (_g_net == net) {
    _g_net = NULL;
    YAWT_q_con_set_event_handler(NULL);
  }
}

TestUdpServer *test_udp_server_add(TestUdp *net) {
  if (!net) return NULL;
  if (net->nservers >= TEST_UDP_MAX_SERVERS) {
    _seterr(net, "too many servers (max %d)", TEST_UDP_MAX_SERVERS);
    return NULL;
  }

  TestUdpServer *s = &net->servers[net->nservers];
  memset(s, 0, sizeof(*s));
  s->sock.kind = TEST_UDP_EP_SERVER;
  s->sock.owner = s;
  s->sock.fd = test_net_open_socket(&s->sa);
  if (s->sock.fd < 0) {
    _seterr(net, "server bind: %s", strerror(errno));
    return NULL;
  }

  s->cred = YAWT_q_crypto_cred_new(net->cert.cert, net->cert.key, net->cert.cert);
  if (!s->cred) {
    _seterr(net, "server credentials");
    close(s->sock.fd);
    s->sock.fd = -1;
    return NULL;
  }

  s->endpoint = (YAWT_Q_Endpoint_t){
    .role = YAWT_Q_ROLE_SERVER,
    .cred = s->cred,
    .user_data = &s->sock,
  };
  net->nservers++;
  return s;
}

TestUdpPair *test_udp_pair_add(TestUdp *net, TestUdpServer *srv,
                               const YAWT_Q_FlowControl_t *local_fc) {
  if (!net || !srv) return NULL;
  if (net->npairs >= TEST_UDP_MAX_PAIRS) {
    _seterr(net, "too many pairs (max %d)", TEST_UDP_MAX_PAIRS);
    return NULL;
  }

  TestUdpPair *p = &net->pairs[net->npairs];
  memset(p, 0, sizeof(*p));
  p->sock.kind = TEST_UDP_EP_CLIENT;
  p->sock.owner = p;
  p->sock.fd = test_net_open_socket(&p->cli_sa);
  if (p->sock.fd < 0) {
    _seterr(net, "client bind: %s", strerror(errno));
    return NULL;
  }

  p->cred = YAWT_q_crypto_cred_new(NULL, NULL, net->cert.cert);
  if (!p->cred) {
    _seterr(net, "client credentials");
    close(p->sock.fd);
    p->sock.fd = -1;
    return NULL;
  }

  p->srv = srv;
  p->endpoint = (YAWT_Q_Endpoint_t){
    .role = YAWT_Q_ROLE_CLIENT,
    .cred = p->cred,
    .user_data = &p->sock,
  };

  YAWT_Q_Con_Create_Info_t info;
  memset(&info, 0, sizeof(info));
  info.peer_addr.addr = &srv->sa;
  info.peer_addr.len = sizeof(srv->sa);
  info.hostname = "localhost";
  YAWT_Q_FlowControl_t fc;
  if (local_fc) {
    fc = *local_fc;
    info.local_fc = &fc;
  }

  /* Visible to the handler before con_connect fires its synchronous EVT_TX. */
  net->npairs++;
  YAWT_Err_t err = YAWT_q_con_connect(&p->endpoint, &info, test_now());
  if (err != YAWT_Q_OK) {
    _seterr(net, "con_connect: %s", YAWT_err_str(err));
    net->npairs--;
    if (p->con) test_con_free(&p->con);
    if (p->cred) YAWT_q_crypto_cred_free(&p->cred);
    close(p->sock.fd);
    memset(p, 0, sizeof(*p));
    return NULL;
  }
  return p;
}

void test_udp_pump(TestUdp *net, double seconds, int (*done)(void)) {
  if (!net) return;
  double deadline = test_now() + seconds;

  while (test_now() < deadline) {
    struct pollfd fds[TEST_UDP_MAX_SERVERS + TEST_UDP_MAX_PAIRS];
    YAWT_Q_Endpoint_t *eps[TEST_UDP_MAX_SERVERS + TEST_UDP_MAX_PAIRS];
    int n = 0;

    for (size_t i = 0; i < net->nservers; i++) {
      fds[n].fd = net->servers[i].sock.fd;
      fds[n].events = POLLIN;
      fds[n].revents = 0;
      eps[n] = &net->servers[i].endpoint;
      n++;
    }
    for (size_t i = 0; i < net->npairs; i++) {
      fds[n].fd = net->pairs[i].sock.fd;
      fds[n].events = POLLIN;
      fds[n].revents = 0;
      eps[n] = &net->pairs[i].endpoint;
      n++;
    }
    if (n == 0) return;

    if (poll(fds, (nfds_t)n, 5) > 0) {
      uint8_t buf[TEST_UDP_RECV_MAX];
      for (int k = 0; k < n; k++) {
        if (!(fds[k].revents & POLLIN)) continue;
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t r = recvfrom(fds[k].fd, buf, sizeof(buf), 0,
                             (struct sockaddr *)&from, &fl);
        if (r <= 0) continue;
        YAWT_Q_PeerAddr_t addr = { .addr = &from, .len = fl };
        YAWT_q_con_rx(eps[k], buf, (size_t)r, &addr, test_now());
      }
    }

    YAWT_q_con_maintain(test_now());
    if (done && done()) return;
  }
}

bool test_udp_all_connected(const TestUdp *net) {
  if (!net || net->npairs == 0) return false;
  for (size_t i = 0; i < net->npairs; i++) {
    if (!net->pairs[i].connected || !net->pairs[i].srv_connected) return false;
  }
  return true;
}

const char *test_udp_error(const TestUdp *net) {
  return net ? net->error : "";
}

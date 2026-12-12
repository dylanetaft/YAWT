/*
 * Stream send window over a real UDP handshake.
 *
 * The window is a count of unacked STREAM frames, not the peer's flow-control
 * credit. This test queues more frames than the window, drains once without
 * letting ACKs back, and checks that only the window left. A later maintain,
 * past the retransmit timeout on the connection clock, must halve that window
 * once and send only the new cap.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gnutls/gnutls.h>

#include "quic.h"
#include "err.h"
#include "quic_connection.h"
#include "quic_view.h"
#include "net_util.h"
#include "udp_harness.h"

#define CHUNK 1284 /* YAWT_Q_STREAM_CHUNK_MAX: one full STREAM frame, one packet */

static TestCert g_cert;
static TestUdp g_udp;
static int g_failures;

static void _report(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  printf("FAIL [cc] ");
  vprintf(fmt, ap);
  printf("\n");
  va_end(ap);
  g_failures++;
}

static void _expect(int cond, const char *fmt, ...) {
  if (cond) return;
  va_list ap;
  va_start(ap, fmt);
  printf("FAIL [cc] ");
  vprintf(fmt, ap);
  printf("\n");
  va_end(ap);
  g_failures++;
}

static int _pred_connected(void) {
  return test_udp_all_connected(&g_udp);
}

int main(void) {
  if (!test_net_make_cert("yawt_cc", &g_cert)) return 77;
  test_udp_init(&g_udp, &g_cert);
  gnutls_global_init();

  TestUdpServer *srv = test_udp_server_add(&g_udp);
  if (!srv) {
    _report("%s", test_udp_error(&g_udp));
    return 1;
  }
  TestUdpPair *udp = test_udp_pair_add(&g_udp, srv, NULL);
  if (!udp) {
    _report("%s", test_udp_error(&g_udp));
    return 1;
  }
  test_udp_pump(&g_udp, 5.0, _pred_connected);
  if (!_pred_connected() || !udp->srv_con) {
    _report("handshake did not complete");
    return 1;
  }

  YAWT_Q_Context_t *sender = udp->srv_con;
  TestConView before;
  test_con_view(sender, &before);
  uint32_t window = before.stream_cwnd;
  _expect(window >= 2, "window is %u after the handshake, expected at least 2", window);
  _expect(before.delivery_ewma > 0.99,
          "delivery average is %.3f after a clean handshake", before.delivery_ewma);
  if (window < 2) return 1;

  /* Hold the retransmit timer off the observation. A loopback SRTT would
   * otherwise declare the flight lost in milliseconds. */
  test_set_smoothed_rtt(sender, 1.0);
  udp->drop_large_tx = 10000;

  size_t nframes = (size_t)window + 8;
  size_t nbytes = nframes * CHUNK;
  uint8_t *buf = calloc(1, nbytes);
  if (!buf) {
    _report("out of memory");
    return 1;
  }
  YAWT_Q_IoVec_t iov = { .buf = buf, .len = nbytes };
  YAWT_Err_t err = YAWT_q_con_send_stream(sender, YAWT_Q_S_BIDI, &iov, 1, 0);
  _expect(err == YAWT_Q_OK, "send_stream failed: %s", YAWT_err_str(err));

  double t = test_now();
  YAWT_q_con_maintain(t);

  TestConView held;
  test_con_view(sender, &held);
  _expect(held.stream_cwnd == window,
          "window moved from %u to %u with no ACK and no timeout",
          window, held.stream_cwnd);
  _expect(held.stream_frames_in_flight == window,
          "in flight %zu, window %u: the cap did not hold the extra frames",
          held.stream_frames_in_flight, window);
  _expect(held.tx_pending_frames > held.stream_frames_in_flight,
          "nothing was left queued behind the window (pending %zu, in flight %zu)",
          held.tx_pending_frames, held.stream_frames_in_flight);
  _expect(held.delivery_ewma > 0.99,
          "delivery average fell to %.3f before any timeout", held.delivery_ewma);

  /* One clock jump, one maintain. Every frame in the flight shares last_sent
   * from the maintain above, so they time out together and the window halves
   * once. The resend is a new flight of the new cap, still dropped. */
  YAWT_q_con_maintain(t + 5.0);

  TestConView cut;
  test_con_view(sender, &cut);
  uint32_t halved = window / 2;
  if (halved < 2) halved = 2;
  _expect(cut.stream_cwnd == halved,
          "window is %u after one timeout pass, expected %u",
          cut.stream_cwnd, halved);
  _expect(cut.delivery_ewma < 0.5,
          "delivery average is %.3f after a lost flight, expected it to remember the loss",
          cut.delivery_ewma);
  _expect(cut.stream_frames_in_flight == cut.stream_cwnd,
          "resent %zu frames, window %u",
          cut.stream_frames_in_flight, cut.stream_cwnd);

  free(buf);
  test_udp_free(&g_udp);
  gnutls_global_deinit();
  test_net_cleanup_cert(&g_cert);
  if (g_failures) {
    printf("%d check(s) failed\n", g_failures);
    return 1;
  }
  printf("cc stream window: passed (window %u -> %u)\n", window, halved);
  return 0;
}

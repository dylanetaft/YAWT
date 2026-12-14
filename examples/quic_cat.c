#define _POSIX_C_SOURCE 200809L

#include <ev.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <gnutls/gnutls.h>
#include <quic_connection.h>
#include <quic_types.h>

/*
 * quic_cat: a netcat-style QUIC stream pipe for two processes.
 *
 * One bidirectional stream carries data in both directions:
 *
 *   producer ---- stdin / --bytes generated ----> send_stream ---->
 *   receiver counts [/ writes stdout] --rx-delay--> ACK back to sender
 *
 * The receiver sleep (--rx-delay-ms) sits in the EVT_STREAM handler. UDP is
 * nonblocking: one readable turn drains every pending datagram, and the ACK
 * for that burst is sent only after the drain. The sleep therefore delays
 * this packet's ACK and the next recv, like a struggling consumer. The peer
 * is a separate process, so its retransmit/maintenance timers keep running
 * in real time while this side sleeps -- the sender is not frozen the way a
 * single-process harness is.
 *
 * Received stream bytes go to stdout in pipe mode, so all diagnostics and
 * the machine-parseable FINAL lines go to stderr.
 *
 *   quic_cat: FINAL dir=rx status=ok bytes=131072 elapsed_s=2.61 kb_s=49.02 ...
 *
 * KB/s here is bytes/1024/elapsed_s.
 *
 * Single-connection tool: the first connection wins; later ones are ignored.
 */

#define UDP_BUF_SIZE 65535
#define DEFAULT_CHUNK_SIZE 65536
#define MAX_CHUNK_SIZE (1u << 20)
/* Feed a chunk only when nothing is in flight. send_stream queues
 * unconditionally, and the in-flight count does not include unsent queued
 * frames, so any nonzero threshold would let per-ACK feeding outrun the
 * drain and flood the TX slab again. Gating on zero bounds the backlog to
 * one chunk plus the congestion window. */

typedef enum { SRC_NONE, SRC_STDIN, SRC_GENERATED } SourceMode;

static int g_sockfd = -1;
static YAWT_Q_Crypto_Cred_t *g_cred;
static YAWT_Q_Endpoint_t g_ep;
static struct ev_loop *g_loop;
static uint8_t g_recv_buf[UDP_BUF_SIZE];

/* Options */
static bool g_is_server;
static const char *g_cert_file = "cert.pem";
static const char *g_key_file = "key.pem";
static const char *g_ca_file;
static char *g_host;       /* client: SNI / connect host */
static char *g_port_str;   /* client: service string */
static uint16_t g_listen_port;

static SourceMode g_source_mode;
static bool g_send_bytes_set;
static uint64_t g_send_bytes;
static bool g_expect_bytes_set;
static uint64_t g_expect_bytes;
static bool g_no_stdin;
static bool g_to_stdout;
static bool g_discard;
static size_t g_chunk_size = DEFAULT_CHUNK_SIZE;
static double g_rx_delay_ms;
static double g_report_sec = 1.0;
static double g_timeout_sec; /* 0 = none; default resolved in main */

static bool g_sink_stdout;
static bool g_verbose;
static int g_data_fd = STDOUT_FILENO;

/* Connection / stream state */
static YAWT_Q_Context_t *g_con;
static bool g_connected;
static uint64_t g_stream_id;
static bool g_have_stream_id;
static bool g_close_started;
static bool g_final_printed;
static bool g_had_error;
static int g_exit_code = 1;

static ev_io g_udp_watcher;
static ev_io g_stdin_watcher;
static bool g_stdin_watcher_started;
static ev_timer g_maintain_watcher;
static ev_timer g_report_watcher;
static ev_timer g_timeout_watcher;
static ev_signal g_sigint_watcher;
static ev_signal g_sigterm_watcher;
static uint8_t *g_chunk_buf;

static double g_start_at;
static double g_connected_at;
static double g_rx_first_at;
static double g_rx_last_at;
static uint64_t g_rx_bytes;
static uint64_t g_tx_bytes; /* app bytes handed to send_stream */
static uint64_t g_gen_sent;
static uint64_t g_wire_bytes; /* EVT_TX packet bytes */
static uint64_t g_wire_pkts;
static bool g_peer_fin;
static bool g_tx_fin_sent;
static bool g_tx_done;
static bool g_source_started;

/* Control uni-stream: 1-byte 'F' (sender finished) / 'D' (receiver done).
 * Needed because a zero-length FIN at the current offset is not delivered
 * as EVT_STREAM by the library (it is swallowed as duplicate data), so the
 * peer cannot observe an empty stream half closing that way -- e.g. a
 * sink-only server answering a benchmark client. Data stays on the bidi
 * stream; these bytes are never counted or written to stdout. */
static uint64_t g_ctrl_stream_id;
static bool g_have_ctrl_stream_id;
static bool g_ctrl_fin_sent;
static bool g_ctrl_done_sent;
static bool g_peer_sender_done;
static bool g_peer_receiver_done;

static double g_last_report_at;
static uint64_t g_last_report_rx;
static uint64_t g_last_report_tx;

static void _maybe_finish(double now);
static void _ensure_source_started(void);
static void _resume_source(void);
static void _print_final(const char *status, double now);

static void _usage(const char *prog) {
  fprintf(stderr,
      "usage:\n"
      "  %s --listen PORT --cert cert.pem --key key.pem [opts]\n"
      "  %s --connect HOST:PORT --ca cert.pem [opts]\n"
      "\n"
      "options:\n"
      "  --bytes N          connect: generate N bytes; listen: expect N bytes\n"
      "  --send-bytes N     generate exactly N bytes (either mode)\n"
      "  --expect-bytes N   finish receiving after N bytes (either mode)\n"
      "  --rx-delay-ms F    sleep F ms per received STREAM frame (slow RX)\n"
      "  --chunk-size N     stdin/generated chunk size (default %d)\n"
      "  --report-sec F     stats interval on stderr, 0 disables (default 1)\n"
      "  --timeout-sec F    abort with nonzero exit after F s, 0 disables\n"
      "  --no-stdin         sink only: do not read stdin as a data source\n"
      "  --to-stdout        write received stream bytes to stdout\n"
      "  --discard          discard received stream bytes (default for --bytes)\n"
      "  --verbose          keep library logging on stdout (pollutes piped output)\n"
      "  --ca FILE          client CA file (default: skip verification)\n"
      "  -h, --help         this text\n"
      "\n"
      "examples:\n"
      "  quic_cat --listen 4433 --cert cert.pem --key key.pem --rx-delay-ms 25 &\n"
      "  quic_cat --connect localhost:4433 --ca cert.pem --bytes 1048576\n"
      "  cat file | quic_cat --connect host:4433 --ca cert.pem > received\n",
      prog, prog, DEFAULT_CHUNK_SIZE);
}

static int _parse_u64(const char *s, uint64_t *out) {
  if (!s || !*s) return -1;
  errno = 0;
  char *end = NULL;
  unsigned long long v = strtoull(s, &end, 10);
  if (errno != 0 || !end || *end != '\0') return -1;
  *out = (uint64_t)v;
  return 0;
}

static int _parse_double(const char *s, double *out) {
  if (!s || !*s) return -1;
  char *end = NULL;
  double v = strtod(s, &end);
  if (!end || *end != '\0' || v < 0.0) return -1;
  *out = v;
  return 0;
}

static void _sleep_ms(double ms) {
  if (ms <= 0.0) return;
  struct timespec req;
  req.tv_sec = (time_t)(ms / 1000.0);
  req.tv_nsec = (long)((ms - (double)req.tv_sec * 1000.0) * 1e6);
  if (req.tv_nsec < 0) req.tv_nsec = 0;
  if (req.tv_nsec > 999999999L) req.tv_nsec = 999999999L;
  while (nanosleep(&req, &req) != 0 && errno == EINTR) {
    /* resume with remaining time; a signal watcher runs after we return */
  }
}

static int _write_all(int fd, const uint8_t *buf, size_t len) {
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, buf + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    off += (size_t)n;
  }
  return 0;
}

static void _udp_send(const uint8_t *buf, size_t len,
                      const YAWT_Q_PeerAddr_t *peer_addr) {
  ssize_t nsent = sendto(g_sockfd, buf, len, 0,
                         (const struct sockaddr *)peer_addr->addr,
                         (socklen_t)peer_addr->len);
  if (nsent >= 0) {
    g_wire_bytes += (uint64_t)nsent;
    g_wire_pkts++;
  }
}

static bool _rx_done(void) {
  if (g_peer_fin || g_peer_sender_done) return true;
  return g_expect_bytes_set && g_rx_bytes >= g_expect_bytes;
}

/* Complete when our send half is done, the peer's send half is done, and --
 * unless we know exactly how many bytes to expect -- the peer has also
 * signalled it received everything ('D'). The 'D' requirement is what lets
 * a benchmark/piping sender finish promptly on the receiver's signal
 * instead of waiting out the connection-close draining period. */
static bool _is_complete(void) {
  if (!g_tx_done || !_rx_done()) return false;
  return g_expect_bytes_set || g_peer_receiver_done;
}

static const char *_status(void) {
  if (g_had_error) return "error";
  return _is_complete() ? "ok" : "incomplete";
}

/* Cumulative connection counters shown beside KB/s. The stats pointer is
 * owned by the connection; do not retain it past this snapshot. */
typedef struct {
  uint64_t max_data_tx;
  uint64_t max_data_rx;
  uint64_t max_stream_data_tx;
  uint64_t max_stream_data_rx;
  uint64_t rx_ooo_stream_frames;
  uint64_t tx_retransmit_frames;
} ConCounters_t;

static ConCounters_t _con_counters(void) {
  ConCounters_t c = {0};
  const YAWT_Q_ConnectionStats_t *stats = YAWT_q_con_get_stats(g_con);
  if (!stats) return c; /* not connected yet, or connection already gone */
  c.max_data_tx = stats->max_data_tx;
  c.max_data_rx = stats->max_data_rx;
  c.max_stream_data_tx = stats->max_stream_data_tx;
  c.max_stream_data_rx = stats->max_stream_data_rx;
  c.rx_ooo_stream_frames = stats->rx_ooo_stream_frames;
  c.tx_retransmit_frames = stats->tx_retransmit_frames;
  return c;
}

static void _print_counters(FILE *out, const ConCounters_t *c) {
  fprintf(out,
      " max_data_tx=%llu max_data_rx=%llu max_stream_data_tx=%llu"
      " max_stream_data_rx=%llu rx_ooo_stream_frames=%llu"
      " tx_retransmit_frames=%llu",
      (unsigned long long)c->max_data_tx,
      (unsigned long long)c->max_data_rx,
      (unsigned long long)c->max_stream_data_tx,
      (unsigned long long)c->max_stream_data_rx,
      (unsigned long long)c->rx_ooo_stream_frames,
      (unsigned long long)c->tx_retransmit_frames);
}

static void _print_final(const char *status, double now) {
  if (g_final_printed) return;
  g_final_printed = true;

  double rx_elapsed = 0.0;
  if (g_rx_bytes > 0 && g_rx_first_at > 0.0 && g_rx_last_at >= g_rx_first_at)
    rx_elapsed = g_rx_last_at - g_rx_first_at;
  double tx_ref = g_connected_at > 0.0 ? g_connected_at : g_start_at;
  double tx_elapsed = (tx_ref > 0.0 && now > tx_ref) ? now - tx_ref : 0.0;

  double rx_kb_s = rx_elapsed > 0.0 ? ((double)g_rx_bytes / 1024.0) / rx_elapsed : 0.0;
  double tx_kb_s = tx_elapsed > 0.0 ? ((double)g_tx_bytes / 1024.0) / tx_elapsed : 0.0;

  ConCounters_t counters = _con_counters();
  fprintf(stderr,
      "quic_cat: FINAL dir=rx status=%s bytes=%llu elapsed_s=%.3f kb_s=%.3f "
      "wire_bytes=%llu wire_pkts=%llu",
      status, (unsigned long long)g_rx_bytes, rx_elapsed, rx_kb_s,
      (unsigned long long)g_wire_bytes, (unsigned long long)g_wire_pkts);
  _print_counters(stderr, &counters);
  fputc('\n', stderr);
  fprintf(stderr,
      "quic_cat: FINAL dir=tx status=%s bytes=%llu elapsed_s=%.3f kb_s=%.3f "
      "wire_bytes=%llu wire_pkts=%llu",
      status, (unsigned long long)g_tx_bytes, tx_elapsed, tx_kb_s,
      (unsigned long long)g_wire_bytes, (unsigned long long)g_wire_pkts);
  _print_counters(stderr, &counters);
  fputc('\n', stderr);
  fflush(stderr);
}

/* Queue bytes on the stream. fin=1 ends our send half. */
static int _send_chunk(const uint8_t *buf, size_t len, int fin) {
  if (!g_con || !g_have_stream_id) return -1;
  YAWT_Q_IoVec_t iov = { .buf = buf, .len = len };
  const YAWT_Q_IoVec_t *iovp = len > 0 ? &iov : NULL;
  int count = len > 0 ? 1 : 0;
  YAWT_Err_t err = YAWT_q_con_send_stream(g_con, g_stream_id, iovp, count, fin);
  if (err != YAWT_Q_OK) {
    fprintf(stderr, "quic_cat: send_stream failed: %s\n", YAWT_err_str(err));
    g_had_error = true;
    return -1;
  }
  g_tx_bytes += len;
  if (fin) {
    g_tx_fin_sent = true;
    g_tx_done = true;
    if (g_stdin_watcher_started) {
      ev_io_stop(g_loop, &g_stdin_watcher);
      g_stdin_watcher_started = false;
    }
  }
  return 0;
}

static int _finish_tx(void) {
  if (g_tx_fin_sent) return 0;
  return _send_chunk(NULL, 0, 1);
}

static int _send_ctrl_byte(uint8_t b) {
  if (!g_con || !g_have_ctrl_stream_id) return -1;
  YAWT_Q_IoVec_t iov = { .buf = &b, .len = 1 };
  YAWT_Err_t err = YAWT_q_con_send_stream(g_con, g_ctrl_stream_id, &iov, 1, 0);
  if (err != YAWT_Q_OK) {
    fprintf(stderr, "quic_cat: control send_stream failed: %s\n",
            YAWT_err_str(err));
    g_had_error = true;
    return -1;
  }
  return 0;
}

/* Emit pending control bytes: 'F' once our send half is finished (or
 * immediately for a sink-only side, which never sends data), 'D' once the
 * peer's send half is done / our expectation is met. */
static void _send_ctrls_if_needed(void) {
  if (!g_con || !g_have_ctrl_stream_id || g_had_error) return;
  if (!g_ctrl_fin_sent &&
      (g_source_mode == SRC_NONE || g_tx_fin_sent)) {
    if (_send_ctrl_byte('F') == 0) g_ctrl_fin_sent = true;
  }
  if (!g_ctrl_done_sent && _rx_done()) {
    if (_send_ctrl_byte('D') == 0) g_ctrl_done_sent = true;
  }
}

/* True while no STREAM frames are in flight (sent but not yet ACKed). */
static bool _tx_room(void) {
  return YAWT_q_con_stream_frames_in_flight(g_con) == 0;
}

/* Generated source: feed one chunk per call, only when nothing is in
 * flight. Callers re-invoke after ACKs are processed (UDP callback,
 * maintain tick), so feeding is ACK-clocked and the queued backlog stays
 * bounded instead of flooding the whole transfer into the TX slab. */
static void _send_generated(void) {
  if (g_send_bytes == 0) {
    _finish_tx();
    return;
  }
  if (g_gen_sent >= g_send_bytes || !_tx_room()) return;
  uint64_t remaining = g_send_bytes - g_gen_sent;
  size_t n = remaining < (uint64_t)g_chunk_size ? (size_t)remaining
                                                : g_chunk_size;
  for (size_t i = 0; i < n; i++)
    g_chunk_buf[i] = (uint8_t)((g_gen_sent + i) % 251u);
  int fin = (g_gen_sent + n >= g_send_bytes);
  if (_send_chunk(g_chunk_buf, n, fin) != 0) return;
  g_gen_sent += n;
}

static void _ensure_source_started(void) {
  if (g_source_started || g_tx_done || g_had_error) return;
  if (!g_con || !g_connected || !g_have_stream_id) return;
  if (g_source_mode == SRC_GENERATED) {
    g_source_started = true;
    _send_generated();
  } else if (g_source_mode == SRC_STDIN) {
    /* Nonblocking so _pump_stdin() can also run from the UDP callback
     * after ACKs free queue room, without stalling the loop on read. */
    int fl = fcntl(STDIN_FILENO, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(STDIN_FILENO, F_SETFL, fl | O_NONBLOCK);
    g_source_started = true;
    ev_io_start(g_loop, &g_stdin_watcher);
    g_stdin_watcher_started = true;
  }
}

/*
 * Completion check -- deliberately NOT called from inside the EVT_STREAM
 * handler. The readable turn still has to enqueue this burst's ACKs and
 * flush them after the handler returns. Callers invoke it after that flush,
 * after con_maintain returns, and after a stdin send.
 */
static void _maybe_finish(double now) {
  if (!g_con || g_close_started || g_final_printed) return;

  _send_ctrls_if_needed();
  if (g_had_error || !_is_complete()) return;

  g_close_started = true;
  _print_final(_status(), now);
  if (strcmp(_status(), "ok") == 0) g_exit_code = 0;
  YAWT_q_con_close(g_con, 0);
  YAWT_q_con_flush_tx(g_con, now); /* CONNECTION_CLOSE (and any final ACK) */
  ev_break(g_loop, EVBREAK_ALL);
}

static void _on_event(YAWT_Q_Context_t *con,
                      YAWT_Q_EventType_t event,
                      YAWT_Q_EventParam_t param) {
  switch (event) {
    case YAWT_Q_EVT_TX:
      _udp_send(param.P_EVT_TX.buf, param.P_EVT_TX.len, param.P_EVT_TX.peer);
      break;

    case YAWT_Q_EVT_CONNECTED:
      if (g_con && g_con != con) break; /* single-connection tool */
      g_con = con;
      if (!g_connected) {
        g_connected = true;
        g_connected_at = ev_now(g_loop);
        g_last_report_at = g_connected_at;
        fprintf(stderr, "quic_cat: connected (role=%s)\n",
                g_is_server ? "server" : "client");
        fflush(stderr);
      }
      if (!g_is_server && !g_have_stream_id) {
        g_stream_id = YAWT_q_con_next_stream_id(con, true);
        g_have_stream_id = true;
      }
      if (!g_have_ctrl_stream_id) {
        g_ctrl_stream_id = YAWT_q_con_next_stream_id(con, false);
        g_have_ctrl_stream_id = true;
      }
      _ensure_source_started();
      _send_ctrls_if_needed();
      break;

    case YAWT_Q_EVT_STREAM: {
      const YAWT_Q_Frame_Stream_t *f = param.P_EVT_STREAM.frame;
      /* Control uni-stream first: client ctrl is stream 2, server ctrl is 3
       * (first uni stream each side allocates on connect). */
      uint64_t peer_ctrl_id = g_is_server ? 2 : 3;
      if (f->stream_id == peer_ctrl_id) {
        if (f->data_len > 0 && f->data) {
          if (f->data[0] == 'F') g_peer_sender_done = true;
          else if (f->data[0] == 'D') g_peer_receiver_done = true;
        }
        if (f->fin) g_peer_sender_done = true;
        break;
      }
      double now = ev_now(g_loop);
      if (!g_have_stream_id) {
        g_stream_id = f->stream_id;
        g_have_stream_id = true;
      }
      if (f->data_len > 0) {
        if (g_rx_first_at == 0.0) g_rx_first_at = now;
        g_rx_last_at = now;
      }
      g_rx_bytes += f->data_len;
      if (f->fin) g_peer_fin = true;
      if (g_sink_stdout && f->data_len > 0) {
        if (_write_all(g_data_fd, f->data, (size_t)f->data_len) != 0 &&
            !g_had_error) {
          fprintf(stderr, "quic_cat: stdout write failed: %s\n",
                  strerror(errno));
          g_had_error = true;
        }
      }
      /* Slow-receiver stall. This burst's ACK is sent only after the
       * readable turn finishes draining the socket, and the next datagram
       * is not read until this sleep returns, so the delay hits both. */
      _sleep_ms(g_rx_delay_ms);
      break;
    }

    case YAWT_Q_EVT_CLOSE:
      if (!g_final_printed) {
        _print_final(_status(), ev_now(g_loop));
        if (strcmp(_status(), "ok") == 0) g_exit_code = 0;
      }
      ev_break(g_loop, EVBREAK_ALL);
      break;

    default:
      break;
  }
}

/* Send what this readable turn held. g_con is published by EVT_CONNECTED,
 * which is after the handshake, so the server's first flight has no pointer
 * here. maintain drains every connection's tx buffer. It does not build
 * ACKs; those stay held until a later turn has g_con and calls ack2.
 * now is the flush clock, not the receive timestamp: the handler may have
 * slept, and last_sent must not already be in the past. */
static void _flush_held(double now) {
  if (!g_con) {
    YAWT_q_con_maintain(now);
    return;
  }
  YAWT_q_enqueue_frame_ack2(g_con);
  YAWT_q_con_flush_tx(g_con, now);
}

static void _udp_read_cb(EV_P_ ev_io *w, int revents) {
  (void)w;
  (void)revents;
  /* One timestamp for the burst. Packets already queued are one ACK. */
  double now = ev_now(loop);
  bool got = false;
  for (;;) {
    struct sockaddr_storage from_addr;
    socklen_t from_len = sizeof(from_addr);
    ssize_t nread = recvfrom(g_sockfd, g_recv_buf, sizeof(g_recv_buf),
                             MSG_DONTWAIT,
                             (struct sockaddr *)&from_addr, &from_len);
    if (nread < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      perror("quic_cat: recvfrom");
      break;
    }
    YAWT_Q_PeerAddr_t peer = { .addr = &from_addr, .len = from_len };
    YAWT_q_con_rx_held(&g_ep, g_recv_buf, (size_t)nread, &peer, now);
    got = true;
  }
  if (!got) return;
  _flush_held(ev_now(loop));
  _ensure_source_started(); /* server may have just learned the stream id */
  _resume_source();         /* ACKs may have freed library queue room */
  _maybe_finish(ev_now(loop));
}

static void _stdin_watcher_stop(void) {
  if (g_stdin_watcher_started) {
    ev_io_stop(g_loop, &g_stdin_watcher);
    g_stdin_watcher_started = false;
  }
}

/* Read+queue one stdin chunk, only when nothing is in flight, then park
 * the watcher; _resume_source() restarts it after ACKs are processed. */
static void _pump_stdin(void) {
  if (!g_con || !g_connected || !g_have_stream_id || g_tx_done || g_had_error) return;
  if (!_tx_room()) {
    _stdin_watcher_stop();
    return;
  }
  ssize_t n = read(STDIN_FILENO, g_chunk_buf, g_chunk_size);
  if (n > 0) {
    if (_send_chunk(g_chunk_buf, (size_t)n, 0) != 0) {
      _stdin_watcher_stop();
      return;
    }
    /* Nothing is in flight, so no ACK will drain this chunk. con_rx has
     * already returned; don't wait for the maintain timer. */
    YAWT_q_con_flush_tx(g_con, ev_now(g_loop));
    _stdin_watcher_stop(); /* resume after ACKs */
    return;
  }
  if (n == 0) {
    _stdin_watcher_stop();
    _finish_tx();
    YAWT_q_con_flush_tx(g_con, ev_now(g_loop));
    return;
  }
  if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return;
  fprintf(stderr, "quic_cat: stdin read failed: %s\n", strerror(errno));
  g_had_error = true;
  _stdin_watcher_stop();
}

/* Feed more source data after ACKs (or maintain) freed library queue room. */
static void _resume_source(void) {
  if (!g_con || g_tx_done || g_had_error) return;
  if (g_source_mode == SRC_STDIN) {
    if (!g_stdin_watcher_started && _tx_room()) {
      ev_io_start(g_loop, &g_stdin_watcher);
      g_stdin_watcher_started = true;
      _pump_stdin();
    }
  } else if (g_source_mode == SRC_GENERATED) {
    if (_tx_room()) {
      _send_generated();
      YAWT_q_con_flush_tx(g_con, ev_now(g_loop)); /* see _pump_stdin */
    }
  }
}

static void _stdin_cb(EV_P_ ev_io *w, int revents) {
  (void)w;
  (void)revents;
  _pump_stdin();
  _maybe_finish(ev_now(loop));
}

static void _maintain_cb(EV_P_ ev_timer *w, int revents) {
  (void)w;
  (void)revents;
  double now = ev_now(loop);
  YAWT_q_con_maintain(now);
  const YAWT_Q_MaintenanceConfig_t *mcfg = YAWT_q_con_get_maint_config();
  w->repeat = mcfg->min_maint_interval;
  ev_timer_again(loop, w);
  _ensure_source_started();
  _resume_source();
  _maybe_finish(ev_now(loop));
}

static void _report_cb(EV_P_ ev_timer *w, int revents) {
  (void)w;
  (void)revents;
  if (!g_connected) return;
  double now = ev_now(loop);
  double dt = now - g_last_report_at;
  double rx_kb_s = 0.0, tx_kb_s = 0.0;
  if (dt > 0.0) {
    rx_kb_s = ((double)(g_rx_bytes - g_last_report_rx) / 1024.0) / dt;
    tx_kb_s = ((double)(g_tx_bytes - g_last_report_tx) / 1024.0) / dt;
  }
  ConCounters_t counters = _con_counters();
  fprintf(stderr,
      "quic_cat: tick rx_bytes=%llu rx_kb_s=%.2f tx_bytes=%llu tx_kb_s=%.2f",
      (unsigned long long)g_rx_bytes, rx_kb_s,
      (unsigned long long)g_tx_bytes, tx_kb_s);
  _print_counters(stderr, &counters);
  fputc('\n', stderr);
  fflush(stderr);
  g_last_report_at = now;
  g_last_report_rx = g_rx_bytes;
  g_last_report_tx = g_tx_bytes;
}

static void _timeout_cb(EV_P_ ev_timer *w, int revents) {
  (void)w;
  (void)revents;
  fprintf(stderr, "quic_cat: timeout after %.1fs\n", g_timeout_sec);
  _print_final("timeout", ev_now(loop));
  g_exit_code = 2;
  ev_break(loop, EVBREAK_ALL);
}

static void _signal_cb(EV_P_ ev_signal *w, int revents) {
  (void)revents;
  _print_final(_status(), ev_now(loop));
  g_exit_code = 128 + w->signum;
  ev_break(loop, EVBREAK_ALL);
}

/* Split HOST:PORT (client) or PORT / HOST:PORT (listen). */
static int _split_hostport(const char *s, char **host_out, char **port_out) {
  const char *port;
  if (s[0] == '[') {
    const char *close = strchr(s, ']');
    if (!close || close[1] != ':') return -1;
    *host_out = strndup(s + 1, (size_t)(close - (s + 1)));
    port = close + 2;
  } else {
    const char *colon = strrchr(s, ':');
    if (!colon) return -1;
    *host_out = strndup(s, (size_t)(colon - s));
    port = colon + 1;
  }
  if (!*host_out || !*port) return -1;
  *port_out = strdup(port);
  return *port_out ? 0 : -1;
}

int main(int argc, char *argv[]) {
  const char *prog = argv[0];
  const char *listen_arg = NULL;
  const char *connect_arg = NULL;
  bool bytes_set = false;
  uint64_t bytes_val = 0;
  bool timeout_set = false;
  bool report_set = false;

  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
      _usage(prog);
      return 0;
    } else if (strcmp(a, "--listen") == 0 && i + 1 < argc) {
      listen_arg = argv[++i];
    } else if (strcmp(a, "--connect") == 0 && i + 1 < argc) {
      connect_arg = argv[++i];
    } else if (strcmp(a, "--cert") == 0 && i + 1 < argc) {
      g_cert_file = argv[++i];
    } else if (strcmp(a, "--key") == 0 && i + 1 < argc) {
      g_key_file = argv[++i];
    } else if (strcmp(a, "--ca") == 0 && i + 1 < argc) {
      g_ca_file = argv[++i];
    } else if (strcmp(a, "--bytes") == 0 && i + 1 < argc) {
      if (_parse_u64(argv[++i], &bytes_val) != 0) goto bad_arg;
      bytes_set = true;
    } else if (strcmp(a, "--send-bytes") == 0 && i + 1 < argc) {
      if (_parse_u64(argv[++i], &g_send_bytes) != 0) goto bad_arg;
      g_send_bytes_set = true;
    } else if (strcmp(a, "--expect-bytes") == 0 && i + 1 < argc) {
      if (_parse_u64(argv[++i], &g_expect_bytes) != 0) goto bad_arg;
      g_expect_bytes_set = true;
    } else if (strcmp(a, "--rx-delay-ms") == 0 && i + 1 < argc) {
      if (_parse_double(argv[++i], &g_rx_delay_ms) != 0) goto bad_arg;
    } else if (strcmp(a, "--report-sec") == 0 && i + 1 < argc) {
      if (_parse_double(argv[++i], &g_report_sec) != 0) goto bad_arg;
      report_set = true;
    } else if (strcmp(a, "--timeout-sec") == 0 && i + 1 < argc) {
      if (_parse_double(argv[++i], &g_timeout_sec) != 0) goto bad_arg;
      timeout_set = true;
    } else if (strcmp(a, "--chunk-size") == 0 && i + 1 < argc) {
      uint64_t v;
      if (_parse_u64(argv[++i], &v) != 0 || v == 0 || v > MAX_CHUNK_SIZE)
        goto bad_arg;
      g_chunk_size = (size_t)v;
    } else if (strcmp(a, "--no-stdin") == 0) {
      g_no_stdin = true;
    } else if (strcmp(a, "--to-stdout") == 0) {
      g_to_stdout = true;
    } else if (strcmp(a, "--discard") == 0) {
      g_discard = true;
    } else if (strcmp(a, "--verbose") == 0) {
      g_verbose = true;
    } else {
      goto bad_arg;
    }
    continue;
  bad_arg:
    fprintf(stderr, "quic_cat: bad or incomplete option near '%s'\n", a);
    _usage(prog);
    return 2;
  }
  (void)report_set;

  if ((listen_arg == NULL) == (connect_arg == NULL)) {
    fprintf(stderr, "quic_cat: exactly one of --listen / --connect is required\n");
    _usage(prog);
    return 2;
  }
  g_is_server = listen_arg != NULL;
  if (bytes_set) {
    if (g_is_server && !g_expect_bytes_set) {
      g_expect_bytes = bytes_val;
      g_expect_bytes_set = true;
    }
    if (!g_is_server && !g_send_bytes_set) {
      g_send_bytes = bytes_val;
      g_send_bytes_set = true;
    }
  }

  g_source_mode = g_send_bytes_set ? SRC_GENERATED
                  : g_no_stdin     ? SRC_NONE
                                   : SRC_STDIN;
  g_tx_done = (g_source_mode == SRC_NONE);

  if (g_discard) g_sink_stdout = false;
  else if (g_to_stdout) g_sink_stdout = true;
  else g_sink_stdout = (g_source_mode == SRC_STDIN);

  if (!timeout_set)
    g_timeout_sec = (g_send_bytes_set || g_expect_bytes_set) ? 30.0 : 0.0;

  g_chunk_buf = malloc(g_chunk_size);
  if (!g_chunk_buf) {
    fprintf(stderr, "quic_cat: out of memory\n");
    return 1;
  }

  signal(SIGPIPE, SIG_IGN);

  /* Library logging writes to stdout, which would corrupt piped data.
   * When sinking to stdout, keep a dup of the real stdout for data and
   * point fd 1 at stderr so logs land with our stats instead. */
  if (g_sink_stdout && !g_verbose) {
    int saved = dup(STDOUT_FILENO);
    if (saved >= 0) {
      if (dup2(STDERR_FILENO, STDOUT_FILENO) >= 0) g_data_fd = saved;
      else close(saved);
    }
  }

  gnutls_global_init();

  g_loop = ev_default_loop(0);
  g_start_at = ev_now(g_loop);
  g_last_report_at = g_start_at;

  YAWT_q_con_set_event_handler(_on_event);

  struct sockaddr_storage peer_storage;
  socklen_t peer_len = 0;
  const char *hostname = NULL;

  if (g_is_server) {
    char *host = NULL, *port_s = NULL;
    uint16_t port;
    if (strchr(listen_arg, ':')) {
      if (_split_hostport(listen_arg, &host, &port_s) != 0) {
        fprintf(stderr, "quic_cat: bad --listen '%s'\n", listen_arg);
        return 2;
      }
    } else {
      port_s = strdup(listen_arg);
    }
    uint64_t pv;
    if (!port_s || _parse_u64(port_s, &pv) != 0 || pv == 0 || pv > 65535) {
      fprintf(stderr, "quic_cat: bad listen port '%s'\n", listen_arg);
      return 2;
    }
    port = (uint16_t)pv;
    free(host);
    free(port_s);
    g_listen_port = port;

    g_cred = YAWT_q_crypto_cred_new(g_cert_file, g_key_file, NULL);
    if (!g_cred) {
      fprintf(stderr, "quic_cat: failed to load cert '%s' / key '%s'\n",
              g_cert_file, g_key_file);
      return 1;
    }
    if (YAWT_q_crypto_cert_validate(g_cred, "localhost") != YAWT_Q_OK)
      fprintf(stderr, "quic_cat: certificate validation failed (continuing)\n");

    g_ep = (YAWT_Q_Endpoint_t){ .role = YAWT_Q_ROLE_SERVER, .cred = g_cred };

    g_sockfd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (g_sockfd < 0) { perror("quic_cat: socket"); return 1; }
    int reuse = 1;
    setsockopt(g_sockfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    int v6only = 0;
    setsockopt(g_sockfd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    struct sockaddr_in6 bind_addr = {
      .sin6_family = AF_INET6,
      .sin6_port = htons(port),
      .sin6_addr = in6addr_any,
    };
    if (bind(g_sockfd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0) {
      perror("quic_cat: bind");
      return 1;
    }
    fprintf(stderr, "quic_cat: listening on udp [::]:%u\n", port);
  } else {
    if (_split_hostport(connect_arg, &g_host, &g_port_str) != 0) {
      fprintf(stderr, "quic_cat: bad --connect '%s' (want HOST:PORT)\n",
              connect_arg);
      return 2;
    }
    hostname = g_host;
    g_cred = YAWT_q_crypto_cred_new(NULL, NULL, g_ca_file);
    if (!g_cred) {
      fprintf(stderr, "quic_cat: failed to create credentials\n");
      return 1;
    }
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    int gai = getaddrinfo(g_host, g_port_str, &hints, &res);
    if (gai != 0 || !res) {
      fprintf(stderr, "quic_cat: resolve %s:%s failed: %s\n", g_host,
              g_port_str, gai_strerror(gai));
      return 1;
    }
    memcpy(&peer_storage, res->ai_addr, res->ai_addrlen);
    peer_len = (socklen_t)res->ai_addrlen;
    g_sockfd = socket(res->ai_family, SOCK_DGRAM, 0);
    int family = res->ai_family;
    freeaddrinfo(res);
    if (g_sockfd < 0) { perror("quic_cat: socket"); return 1; }
    (void)family;
    g_ep = (YAWT_Q_Endpoint_t){ .role = YAWT_Q_ROLE_CLIENT, .cred = g_cred };
  }
  fflush(stderr);

  /* Drain until EAGAIN in the readable callback. MSG_DONTWAIT covers the
   * same case if this fcntl is ever dropped. */
  int fl = fcntl(g_sockfd, F_GETFL, 0);
  if (fl < 0 || fcntl(g_sockfd, F_SETFL, fl | O_NONBLOCK) != 0) {
    perror("quic_cat: O_NONBLOCK");
    return 1;
  }

  ev_io_init(&g_udp_watcher, _udp_read_cb, g_sockfd, EV_READ);
  ev_io_start(g_loop, &g_udp_watcher);

  ev_io_init(&g_stdin_watcher, _stdin_cb, STDIN_FILENO, EV_READ);
  /* started by _ensure_source_started() once connected + stream known */

  ev_timer_init(&g_maintain_watcher, _maintain_cb, 0.05, 0);
  ev_timer_start(g_loop, &g_maintain_watcher);

  if (g_report_sec > 0.0) {
    ev_timer_init(&g_report_watcher, _report_cb, g_report_sec, g_report_sec);
    ev_timer_start(g_loop, &g_report_watcher);
  }
  if (g_timeout_sec > 0.0) {
    ev_timer_init(&g_timeout_watcher, _timeout_cb, g_timeout_sec, 0.0);
    ev_timer_start(g_loop, &g_timeout_watcher);
  }
  ev_signal_init(&g_sigint_watcher, _signal_cb, SIGINT);
  ev_signal_start(g_loop, &g_sigint_watcher);
  ev_signal_init(&g_sigterm_watcher, _signal_cb, SIGTERM);
  ev_signal_start(g_loop, &g_sigterm_watcher);

  if (!g_is_server) {
    YAWT_Q_Con_Create_Info_t info;
    memset(&info, 0, sizeof(info));
    info.peer_addr = (YAWT_Q_PeerAddr_t){ .addr = &peer_storage, .len = peer_len };
    info.hostname = hostname;
    if (YAWT_q_con_connect(&g_ep, &info, ev_now(g_loop)) != YAWT_Q_OK) {
      fprintf(stderr, "quic_cat: failed to initiate QUIC connection\n");
      return 1;
    }
  }

  ev_run(g_loop, 0);

  if (!g_final_printed) _print_final(_status(), ev_now(g_loop));
  free(g_chunk_buf);
  free(g_host);
  free(g_port_str);
  YAWT_q_crypto_cred_free(&g_cred);
  gnutls_global_deinit();
  close(g_sockfd);
  ev_loop_destroy(g_loop);
  return g_exit_code;
}

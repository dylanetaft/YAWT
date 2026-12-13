/**
 * @file quic_view.h
 * @brief Test-only snapshot/control helpers for QUIC connection internals.
 *
 * This header is for tests and is never installed or linked into the library.
 * It exists so individual test files do not have to include impl/quic_types.h
 * or poke raw struct fields. The helpers copy values, so tests cannot retain
 * pointers into connection state.
 */

#pragma once
#include <stdbool.h>
#include <stddef.h>
#include "quic_connection.h"
#include "security.h"

typedef struct {
  YAWT_Q_Cid_t local_cid;
  YAWT_Q_Cid_t peer_cid;
  YAWT_Q_Cid_t original_dcid;
  YAWT_Q_Con_Role_t role;
  YAWT_Q_PeerAddr_t peer_addr;
  uint32_t state_flags;
  uint64_t close_code;
  double smoothed_rtt;
  double delivery_ewma;          /* 1 = no recent loss; copy of stats.cc.delivery_ewma */
  uint32_t stream_cwnd;          /* max unacked STREAM frames; copy of stats.cc.stream_cwnd */
  size_t stream_frames_in_flight; /* STREAM frames with last_sent != 0 */
  double last_rx;
  double last_tx;
  double closing_at;

  YAWT_Q_FlowControl_t local_fc;
  YAWT_Q_FlowControl_t peer_fc;
  uint64_t fc_rx_bytes;
  uint64_t fc_tx_bytes;
  uint64_t max_data_tx;
  uint64_t max_data_rx;
  uint64_t max_stream_data_tx;
  uint64_t max_stream_data_rx;
  uint64_t rx_ooo_pkts;
  uint64_t rx_dup_pkts;
  uint64_t rx_ooo_stream_frames;
  uint64_t tx_retransmit_frames;

  uint64_t next_local_stream_id_bidi;
  uint64_t next_local_stream_id_uni;
  uint64_t peer_opened_bidi;
  uint64_t peer_opened_uni;
  uint64_t rx_closed_final_size_sum;

  size_t rx_reorder_items;
  size_t rx_reorder_bytes;
  size_t tx_pending_frames;

  bool retry_token_present;
  bool peer_initial_scid_seen;
} TestConView;

typedef struct {
  bool container_present;
  bool quic_meta_present;
  uint16_t state_flags;
  uint64_t rx_next_offset;
  uint64_t rx_highest_offset;
  uint64_t rx_final_size;
  uint64_t tx_next_offset;
  uint64_t tx_sent_offset;
  uint64_t rx_max_data;
  uint64_t tx_max_data;
  double close_time;
} TestStreamView;

void test_con_view(const YAWT_Q_Context_t *con, TestConView *out);
bool test_stream_view(const YAWT_Q_Context_t *con, uint64_t stream_id,
                      TestStreamView *out);

YAWT_Q_Con_Role_t test_con_role(const YAWT_Q_Context_t *con);
const YAWT_Q_PeerAddr_t *test_con_peer_addr(const YAWT_Q_Context_t *con);

/* Scenario control. These exist to model peer misbehavior or age timers. */
void test_set_peer_fc(YAWT_Q_Context_t *con, const YAWT_Q_FlowControl_t *fc);
void test_set_local_max_streams_bidi(YAWT_Q_Context_t *con, uint64_t max);
void test_set_smoothed_rtt(YAWT_Q_Context_t *con, double rtt);
void test_set_stream_close_time(YAWT_Q_Context_t *con, uint64_t stream_id,
                                double close_time);
void test_set_fc_rx_bytes(YAWT_Q_Context_t *con, uint64_t bytes);

/* Raw connection allocation for small unit tests that need only a context. */
YAWT_Q_Context_t *test_con_new_raw(void);
void test_con_free_raw(YAWT_Q_Context_t **con);

/* Real-connection teardown; wraps the library-internal free. */
void test_con_free(YAWT_Q_Context_t **con);
YAWT_Err_t test_con_set_peer_cid(YAWT_Q_Context_t *con, const uint8_t *id,
                                 uint8_t len);

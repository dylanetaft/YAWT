#include "quic_view.h"

#include <stdlib.h>
#include <string.h>

#include "crypt.h"
#include "impl/quic_connection.h"
#include "impl/quic_types.h"

void test_con_view(const YAWT_Q_Context_t *con, TestConView *out) {
  memset(out, 0, sizeof(*out));
  if (!con) return;

  out->local_cid = con->cid;
  out->peer_cid = con->peer_cid;
  out->original_dcid = con->original_dcid;
  out->role = con->role;
  out->peer_addr = con->peer_addr;
  out->state_flags = con->state;
  out->close_code = con->close_code;
  out->smoothed_rtt = con->stats.smoothed_rtt;
  out->delivery_ewma = con->stats.cc.delivery_ewma;
  out->stream_cwnd = con->stats.cc.stream_cwnd;
  if (con->tx_buffer) {
    ANB_SlabIter_t iter = {0};
    size_t item_size;
    uint8_t *item;
    while ((item = ANB_slab_peek_item_iter(con->tx_buffer, &iter, &item_size)) != NULL) {
      if (item_size != sizeof(YAWT_Q_WireFrame_t)) continue;
      YAWT_Q_WireFrame_t *f = (YAWT_Q_WireFrame_t *)item;
      if (f->type == YAWT_Q_FRAME_STREAM && f->last_sent != 0)
        out->stream_frames_in_flight++;
    }
  }
  out->last_rx = con->stats.last_rx;
  out->last_tx = con->stats.last_tx;
  out->closing_at = con->stats.closing_at;

  out->local_fc = con->local_fc;
  out->peer_fc = con->peer_fc;
  out->fc_rx_bytes = con->stats.fc_rx_bytes;
  out->fc_tx_bytes = con->stats.fc_tx_bytes;
  out->max_data_tx = con->stats.max_data_tx;
  out->max_data_rx = con->stats.max_data_rx;
  out->max_stream_data_tx = con->stats.max_stream_data_tx;
  out->max_stream_data_rx = con->stats.max_stream_data_rx;
  out->rx_ooo_pkts = con->stats.rx_ooo_pkts;
  out->rx_dup_pkts = con->stats.rx_dup_pkts;
  out->rx_ooo_stream_frames = con->stats.rx_ooo_stream_frames;
  out->tx_retransmit_frames = con->stats.tx_retransmit_frames;

  out->next_local_stream_id_bidi = con->streams.next_local_stream_id_bidi;
  out->next_local_stream_id_uni = con->streams.next_local_stream_id_uni;
  out->peer_opened_bidi = con->streams.peer_opened_bidi;
  out->peer_opened_uni = con->streams.peer_opened_uni;
  out->rx_closed_final_size_sum = con->streams.rx_closed_final_size_sum;

  out->rx_reorder_items = con->stream_rx ? ANB_slab_item_count(con->stream_rx) : 0;
  out->rx_reorder_bytes = con->stream_rx ? ANB_slab_size(con->stream_rx) : 0;
  out->tx_pending_frames = con->tx_buffer ? ANB_slab_item_count(con->tx_buffer) : 0;

  out->retry_token_present = con->retry_token != NULL;
  out->peer_initial_scid_seen =
      con->crypto ? (YAWT_q_crypto_peer_initial_scid_seen(con->crypto) != 0) : false;
}

bool test_stream_view(const YAWT_Q_Context_t *con, uint64_t stream_id,
                      TestStreamView *out) {
  memset(out, 0, sizeof(*out));
  if (!con) return false;

  YAWT_Q_StreamUserData_t *sud =
      YAWT_q_con_get_stream_userdata((YAWT_Q_Context_t *)con, stream_id);
  out->container_present = sud != NULL;
  if (!sud) return false;

  YAWT_Q_Stream_t *meta = (YAWT_Q_Stream_t *)sud->user_data[YAWT_UD_QUIC];
  out->quic_meta_present = meta != NULL;
  if (!meta) return false;

  out->state_flags = meta->state;
  out->rx_next_offset = meta->rx_next_offset;
  out->rx_highest_offset = meta->rx_highest_offset;
  out->rx_final_size = meta->rx_final_size;
  out->tx_next_offset = meta->tx_next_offset;
  out->tx_sent_offset = meta->tx_sent_offset;
  out->rx_max_data = meta->fc.rx_max_data;
  out->tx_max_data = meta->fc.tx_max_data;
  out->close_time = meta->close_time;
  return true;
}

YAWT_Q_Con_Role_t test_con_role(const YAWT_Q_Context_t *con) {
  return con ? con->role : (YAWT_Q_Con_Role_t)-1;
}

const YAWT_Q_PeerAddr_t *test_con_peer_addr(const YAWT_Q_Context_t *con) {
  return con ? &con->peer_addr : NULL;
}

void test_set_peer_fc(YAWT_Q_Context_t *con, const YAWT_Q_FlowControl_t *fc) {
  if (!con || !fc) return;
  con->peer_fc = *fc;
}

void test_set_local_max_streams_bidi(YAWT_Q_Context_t *con, uint64_t max) {
  if (!con) return;
  con->local_fc.max_streams_bidi = max;
}

void test_set_smoothed_rtt(YAWT_Q_Context_t *con, double rtt) {
  if (!con) return;
  con->stats.smoothed_rtt = rtt;
}

void test_set_stream_close_time(YAWT_Q_Context_t *con, uint64_t stream_id,
                                double close_time) {
  if (!con) return;
  YAWT_Q_StreamUserData_t *sud =
      YAWT_q_con_get_stream_userdata(con, stream_id);
  if (!sud) return;
  YAWT_Q_Stream_t *meta = (YAWT_Q_Stream_t *)sud->user_data[YAWT_UD_QUIC];
  if (meta) meta->close_time = close_time;
}

void test_set_fc_rx_bytes(YAWT_Q_Context_t *con, uint64_t bytes) {
  if (!con) return;
  con->stats.fc_rx_bytes = bytes;
}

YAWT_Q_Context_t *test_con_new_raw(void) {
  return calloc(1, sizeof(YAWT_Q_Context_t));
}

void test_con_free_raw(YAWT_Q_Context_t **con) {
  if (!con) return;
  free(*con);
  *con = NULL;
}

void test_con_free(YAWT_Q_Context_t **con) {
  YAWT_q_con_free(con);
}

YAWT_Err_t test_con_set_peer_cid(YAWT_Q_Context_t *con, const uint8_t *id,
                                 uint8_t len) {
  if (!con) return YAWT_Q_ERR_INVALID_PARAM;
  return YAWT_q_cid_set(&con->peer_cid, id, len);
}

/**
 * @file quic_connection.h
 * @brief QUIC connection lifecycle, I/O, and state management (High-Level API).
 */

/**
 * @addtogroup QUIC_Connection
 * @brief Primary user-facing QUIC API for connection management and I/O.
 */

#pragma once
#include <stdint.h>
#include <allocnbuffer/slab.h>
#include <uthash/uthash.h>
#include <uthash/utlist.h>
#include "quic.h"
#include "crypt.h"

/**
 * @ingroup QUIC_Connection
 * @brief Opaque peer address — the app's own native sockaddr (in/in6/storage).
 * @note QUIC copies the bytes on connect and hands them back verbatim in EVT_TX;
 *       it never inspects them (routing is by CID). In a connection, `addr` is
 *       owned (dup'd in con_create, freed when the connection is reaped). As a
 *       con_rx / Create_Info input it is borrowed — con_create makes its own copy.
 */
typedef struct YAWT_Q_PeerAddr_t {
  void  *addr;   // opaque native sockaddr
  size_t len;
} YAWT_Q_PeerAddr_t;

/**
 * @ingroup QUIC_Connection
 * @brief Socket-level endpoint configuration passed to con_connect / con_rx.
 * @note Owned by userspace (typically stack or static alongside the UDP socket);
 *       no heap allocation or free is needed. QUIC never retains a pointer to
 *       the struct itself — only the opaque @p user_data pointer value is copied
 *       onto connections and echoed back in P_EVT_TX.endpoint_user_data.
 */
typedef struct YAWT_Q_Endpoint_t {
  YAWT_Q_Con_Role_t role;      // YAWT_Q_ROLE_SERVER or YAWT_Q_ROLE_CLIENT
  YAWT_Q_Crypto_Cred_t *cred;  // credentials for new connections on this endpoint
  void *user_data;             // opaque app pointer (e.g., socket fd / app struct)
} YAWT_Q_Endpoint_t;

/**
 * @ingroup QUIC_Connection
 * @brief A QUIC connection.
 * @note Definition in impl/quic_types.h — include it to access fields directly.
 */
typedef struct YAWT_Q_Context_t YAWT_Q_Context_t;

/**
 * @ingroup QUIC_Connection
 * @brief Connection creation parameters.
 */
typedef struct YAWT_Q_Con_Create_Info_t {
  int is_server;
  YAWT_Q_Crypto_Cred_t *cred;
  YAWT_Q_Cid_t peer_cid;
  YAWT_Q_Cid_t original_dcid;
  YAWT_Q_PeerAddr_t peer_addr;
  YAWT_Q_FlowControl_t *local_fc;  // NULL = use global defaults
  const char *hostname;            // SNI hostname for client connections (NULL for server)
  void *endpoint_user_data;        // opaque app pointer from YAWT_Q_Endpoint_t.user_data
  /* Server Retry: the Source Connection ID we advertised in the Retry, recovered
   * from the opened token. con_create mints a random CID when len == 0 (the
   * pre-retry path); a non-zero length both fixes this connection's CID — so the
   * client's retried Initial, whose keys derive from this CID, finds it — and is
   * the signal that this attempt used Retry (we always assign a 20-byte CID, so
   * a zero length never means "Retry with an empty CID"). */
  YAWT_Q_Cid_t local_cid;
} YAWT_Q_Con_Create_Info_t;

/**
 * @ingroup QUIC_Connection
 * @brief Global maintenance configuration.
 * @note Controls retransmit timing and keepalive behavior across all connections.
 *       Frame retransmit wait is 4 * SRTT * attempts, floored at retransmit_min
 *       and capped at 60s. retransmit_initial stands in when there is no SRTT.
 */
typedef struct {
  double retransmit_initial;   // stand-in RTT when smoothed_rtt is 0 (default 0.5s)
  double retransmit_min;       // floor on the computed wait (default 0.001s); 0 = no floor
  double min_maint_interval;   // smallest maintenance interval across all connections
} YAWT_Q_MaintenanceConfig_t;

// ---------------------------------------------------------------------------
// Connection lifecycle. Engine entry points are con_rx (ingress),
// con_flush_tx (send what is queued), and con_maintain (timers). All run
// synchronously on the libev thread and may invoke the event handler
// (see YAWT_Q_EventHandler_t in quic.h).
// ---------------------------------------------------------------------------

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Create a QUIC connection.
 * @details This is created in response to an incoming quic packet
 * with an unrecognized CID, managed by the QUIC library
 * @param info Connection creation parameters.
 * @param now Current time (e.g., from ev_now()), used to arm the idle timer at birth.
 * @return Pointer to the new connection, or NULL on failure.
 * @note Registers it in the CID hash. Lifetime: until close/idle reaping.
 */
YAWT_Q_Context_t *YAWT_q_con_create(YAWT_Q_Con_Create_Info_t *info, double now);

/**
 * @ingroup QUIC_Connection
 * @brief Initiate a QUIC connection as a client.
 * @param ep Client endpoint configuration (role must be YAWT_Q_ROLE_CLIENT;
 *        supplies credentials and opaque endpoint_user_data).
 * @param info Connection parameters (peer_addr=server, hostname=SNI, optional
 *        local_fc). Role, cred, and endpoint_user_data are taken from @p ep.
 * @param now Current time (e.g., from ev_now()).
 * @return YAWT_Q_OK on success, or an error code (e.g., YAWT_Q_ERR_INVALID_PARAM,
 *         YAWT_Q_ERR_ALLOC, YAWT_Q_ERR_INTERNAL_ERROR).
 * @note The connection is owned by the QUIC layer; userspace interacts with it
 *       through the event handler (starting with the initial EVT_TX fired
 *       synchronously before this function returns, through EVT_CLOSE).
 */
YAWT_Err_t YAWT_q_con_connect(const YAWT_Q_Endpoint_t *ep,
                              const YAWT_Q_Con_Create_Info_t *info, double now);

/**
 * @ingroup QUIC_Connection
 * @brief Find a connection by its local Connection ID.
 * @param cid The Connection ID to search for.
 * @return Pointer to the connection, or NULL if not found.
 */
YAWT_Q_Context_t *YAWT_q_con_find_by_cid(const YAWT_Q_Cid_t *cid);

/**
 * @ingroup QUIC_Drive
 * @brief Single ingress for received UDP datagrams.
 * @param ep Endpoint configuration for the receiving socket (required).
 *        Determines client vs. server role, supplies server credentials for
 *        new incoming connections, and tags stateless EVT_TX with user_data.
 * @param data The datagram payload (borrowed for the call). NULL is legal
 *        only when @p len is 0.
 * @param len The datagram length.
 * @param peer_addr The peer's address, required. `addr` must be non-NULL and
 *        `len` greater than 0. Borrowed for the call; copied onto a new server
 *        connection. Retry tokens are bound to these bytes (RFC 9000 §8.1.4),
 *        and EVT_TX hands the pointer back for sendto. NULL or empty is an
 *        error: the datagram is dropped.
 * @param now Current time (e.g., from ev_now()).
 * @return YAWT_Q_OK if the datagram was accepted, including packets discarded
 *         by protocol rules. YAWT_Q_ERR_INVALID_PARAM if @p ep, @p peer_addr,
 *         or @p data is invalid. A packet-parse error if the datagram could
 *         not be framed.
 * @note Looks up/creates the connection, parses, decrypts in-place, and handles frames.
 *       May synchronously emit EVT_CONNECTED / EVT_STREAM / EVT_DATAGRAM.
 *       Before returning, enqueues recorded ACKs and drains each connection this
 *       datagram touched, including ACKs a previous YAWT_q_con_rx_held() left
 *       there. A coalesced datagram is drained once, not once per packet.
 */
YAWT_Err_t YAWT_q_con_rx(const YAWT_Q_Endpoint_t *ep, uint8_t *data, size_t len,
                         const YAWT_Q_PeerAddr_t *peer_addr, double now);

/**
 * @ingroup QUIC_Drive
 * @brief Receive one datagram without sending.
 * @param ep Endpoint configuration for the receiving socket (required).
 *        Same role as YAWT_q_con_rx().
 * @param data The datagram payload (borrowed for the call). NULL is legal
 *        only when @p len is 0.
 * @param len The datagram length.
 * @param peer_addr The peer's address, required. Same rules as YAWT_q_con_rx().
 * @param now Current time (e.g., from ev_now()).
 * @return Same as YAWT_q_con_rx().
 * @note Same processing as YAWT_q_con_rx(), but ack-eliciting packet numbers are
 *       recorded on the connection (one buffer per encryption level) and nothing
 *       is sent. Closing-state CONNECTION_CLOSE and an accepted Retry still go
 *       out; those are not held ACKs. Call YAWT_q_con_flush_tx() to release the
 *       batch; it builds the ACK frames. A later YAWT_q_con_rx() on a
 *       connection this call touched also releases what was held.
 */
YAWT_Err_t YAWT_q_con_rx_held(const YAWT_Q_Endpoint_t *ep, uint8_t *data, size_t len,
                              const YAWT_Q_PeerAddr_t *peer_addr, double now);

/**
 * @ingroup QUIC_Connection
 * @brief Enqueue STREAM frames for the given scatter/gather buffers.
 * @param con The QUIC connection.
 * @param stream_id The target stream ID.
 * @param iov Scatter/gather buffer array.
 * @param iov_count Number of elements in iov.
 * @param fin If true, marks the stream finished after the last chunk.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note Ownership: copies all iov[] data (caller keeps its buffers). This call
 *       only queues. Frames go out from con_rx() after the packet that invoked
 *       the handler, from YAWT_q_con_flush_tx(), or on the next maintain.
 *       They are sent as peer flow-control credit permits; fc_tx_bytes is
 *       updated when frames are placed in a packet, not at enqueue.
 *       Metadata is allocated lazily on first use, only for this ID; flow
 *       control is initialized then. A hardcoded high ID opens every lower ID
 *       of that type at the peer (RFC 9000 §2.1); next_stream_id advances past
 *       it, but those skipped IDs are not closed automatically. A stream that
 *       has already closed is rejected; it is not reopened.
 */
YAWT_Err_t YAWT_q_con_send_stream(YAWT_Q_Context_t *con, uint64_t stream_id,
                                       const YAWT_Q_IoVec_t *iov, int iov_count, int fin);

/**
 * @ingroup QUIC_Connection
 * @brief STREAM frames sent and not yet ACKed on this connection.
 * @param con The QUIC connection.
 * @return In-flight STREAM frame count, or 0 if @p con is NULL.
 * @note ACK-clock signal, not a slab bound. send_stream() always queues
 *       the whole write immediately. This count is STREAM frames with
 *       last_sent != 0; it does not include frames the congestion window
 *       or flow control is still holding. Pausing only while this count
 *       is high does not bound the TX slab. Use
 *       YAWT_q_con_tx_frames_in_queue() for that. The count falls as ACKs
 *       retire frames.
 */
uint32_t YAWT_q_con_stream_frames_in_flight(YAWT_Q_Context_t *con);

/**
 * @ingroup QUIC_Connection
 * @brief Live frames occupying this connection's TX slab.
 * @param con The QUIC connection.
 * @return Number of frames in the TX slab, or 0 if @p con is NULL.
 * @note Occupancy signal, distinct from YAWT_q_con_stream_frames_in_flight().
 *       Counts every live tx_buffer item: unsent frames and frames sent but
 *       not yet ACKed, of every type. ACK frames are removed at send and are
 *       not counted. The count falls when a frame is retired (ACK, one-shot
 *       pop, or a dead-frame drop), not when it is put on the wire.
 *       send_stream() does not consult this and still queues the whole write.
 *       A producer bounds the slab by pausing while this count is high.
 */
size_t YAWT_q_con_tx_frames_in_queue(YAWT_Q_Context_t *con);

/**
 * @ingroup QUIC_Connection
 * @brief Read-only view of this connection's counters, RTT, and congestion state.
 * @param con The QUIC connection.
 * @return Pointer to the live stats owned by @p con, or NULL if @p con is NULL.
 * @note Do not modify or free the result; it is valid until the connection is
 *       freed. Counters are monotonic. Timestamps use the caller's clock.
 */
const YAWT_Q_ConnectionStats_t *YAWT_q_con_get_stats(const YAWT_Q_Context_t *con);

/**
 * @ingroup QUIC_Connection
 * @brief Allocate the next unused locally-initiated stream ID of a given direction.
 * @param con The QUIC connection.
 * @param is_bidi True for a bidirectional stream, false for unidirectional.
 * @return The next stream ID for this connection's role + direction. Returns 0
 *         if @p con is NULL.
 * @note The role half of the stream type (RFC 9000 §2.1) is taken from
 *       con->role, so the caller only picks the direction. Advances an internal
 *       counter; no metadata is allocated here. The stream is created on the
 *       first YAWT_q_con_send_stream(), YAWT_q_con_reset_stream(), or the
 *       first received frame naming it.
 */
uint64_t YAWT_q_con_next_stream_id(YAWT_Q_Context_t *con, bool is_bidi);

/**
 * @ingroup QUIC_Connection
 * @brief Abruptly terminate a stream (send RESET_STREAM).
 * @param con The QUIC connection.
 * @param stream_id The stream to reset.
 * @param app_error_code Application error code.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note RFC 9000 §3.1: Transitions TX to "Reset Sent" state. Metadata is
 *       allocated lazily for this ID on first use, like
 *       YAWT_q_con_send_stream(); a stream that has sent nothing uses
 *       final_size=0. Otherwise final_size is tx_sent_offset, the highest
 *       offset actually sent. Sets RESET_SENT, enqueues RESET_STREAM, and
 *       removes pending STREAM/STREAM_DATA_BLOCKED frames from tx_buffer.
 *       Returns error if the ID is a peer-initiated uni stream, is beyond the
 *       peer's MAX_STREAMS for a local stream, or TX is already terminated.
 */
YAWT_Err_t YAWT_q_con_reset_stream(YAWT_Q_Context_t *con, uint64_t stream_id,
                                         uint64_t app_error_code);

/**
 * @ingroup QUIC_Connection
 * @brief Request peer to stop sending on a stream (send STOP_SENDING).
 * @param con The QUIC connection.
 * @param stream_id The stream to stop receiving.
 * @param app_error_code Application error code.
 * @return YAWT_ERR_OK on success, or an error code.
 * @note RFC 9000 §3.2: Sets STOPPED_SENT flag and enqueues STOP_SENDING. Per §3.3, peer SHOULD
 *       respond with RESET_STREAM. Returns error if stream doesn't exist or RX already terminated.
 */
YAWT_Err_t YAWT_q_con_stop_sending(YAWT_Q_Context_t *con, uint64_t stream_id,
                                          uint64_t app_error_code);

/**
 * @ingroup QUIC_Connection
 * @brief Update the RX flow control limit for a stream and send MAX_STREAM_DATA.
 * @param con The QUIC connection.
 * @param stream_id The stream whose limit is being raised.
 * @param new_limit The new RX limit (must be > current limit).
 * @note Called from within EVT_FLOW_CONTROL handler to communicate the app's decision.
 *       If new_limit <= current limit, no action is taken. A limit above
 *       bytes delivered + the per-stream credit cap is clamped to that.
 *       No action is taken for a stream with no receive half (a locally
 *       initiated unidirectional stream).
 */
void YAWT_q_con_set_stream_rx_limit(YAWT_Q_Context_t *con, uint64_t stream_id, uint64_t new_limit);

/**
 * @ingroup QUIC_Connection
 * @brief Update the connection-level RX flow control limit and send MAX_DATA.
 * @param con The QUIC connection.
 * @param new_limit The new connection-level RX limit (must be > current limit).
 * @note Called from within EVT_FLOW_CONTROL handler to communicate the app's decision.
 *       If new_limit <= current limit, no action is taken. A limit above
 *       bytes delivered + the connection credit cap is clamped to that.
 */
void YAWT_q_con_set_conn_rx_limit(YAWT_Q_Context_t *con, uint64_t new_limit);

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Update the peer's Connection ID.
 * @param con The QUIC connection.
 * @param new_cid The new peer Connection ID; must be 1..20 bytes (RFC 9000 §5.1).
 * @return YAWT_Q_OK, or YAWT_Q_ERR_INVALID_PARAM (NULL/zero length) or
 *         YAWT_Q_ERR_CID_TOO_LONG — in both error cases con->peer_cid is
 *         left unchanged.
 */
YAWT_Err_t YAWT_q_con_update_peer_cid(YAWT_Q_Context_t *con, const YAWT_Q_Cid_t *new_cid);

/**
 * @ingroup QUIC_Connection
 * @brief Set per-slot user data on a QUIC connection.
 * @param con The QUIC connection.
 * @param slot The user data slot identifier (e.g., YAWT_UD_H3).
 * @param p Opaque pointer for the given slot.
 * @note Lifetime is the app's responsibility. QUIC never dereferences it.
 *       Each protocol layer uses its own slot; slots never collide.
 */
void YAWT_q_con_set_user_data(YAWT_Q_Context_t *con, YAWT_Q_UserDataSlot_t slot, void *p);

/**
 * @ingroup QUIC_Connection
 * @brief Get per-slot user data from a QUIC connection.
 * @param con The QUIC connection.
 * @param slot The user data slot identifier.
 * @return The opaque pointer for the given slot, or NULL if con is NULL.
 */
void *YAWT_q_con_get_user_data(YAWT_Q_Context_t *con, YAWT_Q_UserDataSlot_t slot);

/**
 * @ingroup QUIC_Connection
 * @brief Get per-stream user data container for a given stream_id.
 * @param con The QUIC connection.
 * @param stream_id The stream to look up.
 * @return Pointer to the stream's user data container, or NULL if the stream
 *         was never created or has been reaped.
 * @note Upper layers access their slot via sud->user_data[YAWT_UD_H3], etc.
 *       The QUIC layer's own metadata is at sud->user_data[YAWT_UD_QUIC].
 *       Full struct definition in impl/quic_types.h.
 *       A peer-initiated stream below the connection's peer watermark has a
 *       container even if no frame carried data on it: it was opened
 *       implicitly by a higher stream ID (RFC 9000 §2.1).
 *       A closed stream remains in the table as a QUIC-only tombstone for a
 *       short grace period, so this may return a container whose upper-layer
 *       slots are NULL and whose close_time is set.
 */
YAWT_Q_StreamUserData_t *YAWT_q_con_get_stream_userdata(YAWT_Q_Context_t *con, uint64_t stream_id);

/**
 * @ingroup QUIC_Connection
 * @brief Install the process-wide event handler.
 * @param handler The event handler function. Passing NULL restores the built-in no-op default.
 * @note The handler must forward YAWT_Q_EVT_STREAM_CLOSE to every downstream
 *       layer in YAWT_UD order (e.g. YAWT_h3_on_event, YAWT_wt_on_event) so
 *       they can free their per-stream slots when QUIC closes the stream.
 */
void YAWT_q_con_set_event_handler(YAWT_Q_EventHandler_t handler);

/**
 * @ingroup QUIC_Connection
 * @brief Initiate graceful close.
 * @param con The QUIC connection.
 * @param error_code The error code to send.
 * @note This is the application teardown path for client and server
 *       connections. No-op if already closing. Enqueues CONNECTION_CLOSE at
 *       the levels permitted by the handshake state. The actual free
 *       (→ EVT_CLOSE) happens later in YAWT_q_con_maintain(), after ~3x PTO;
 *       keep calling maintain.
 */
void YAWT_q_con_close(YAWT_Q_Context_t *con, uint64_t error_code);

/**
 * @ingroup QUIC_Connection
 * @brief Get a pointer to the current global maintenance config.
 * @return Pointer to the global YAWT_Q_MaintenanceConfig_t.
 */
const YAWT_Q_MaintenanceConfig_t *YAWT_q_con_get_maint_config(void);

/**
 * @ingroup QUIC_Drive
 * @brief Send this connection's queued frames now.
 * @param con The QUIC connection. NULL is a no-op.
 * @param now Current time, the same clock as YAWT_q_con_rx() and
 *            YAWT_q_con_maintain() (e.g. ev_now()). Stamps last_sent.
 * @note Packs whatever is already in the tx buffer (STREAM, RESET_STREAM,
 *       STOP_SENDING, DATAGRAM, MAX_DATA, CONNECTION_CLOSE, ACKs) and emits
 *       EVT_TX. Does not retransmit, ping, idle-timeout, or walk other
 *       connections; keep calling YAWT_q_con_maintain() on its timer.
 *       No-op if @p con is NULL, if the peer is draining (RFC 9000 §10.2.2),
 *       or if a drain is already active (an EVT_TX handler). Unnecessary from
 *       a handler running under con_rx(): that path drains after the handler
 *       returns, and an early flush sends before this packet's ACK is queued.
 *       Builds ACK frames from packet numbers con_rx_held() recorded, then
 *       sends. con_rx() flushes the same way before it returns.
 */
void YAWT_q_con_flush_tx(YAWT_Q_Context_t *con, double now);

/**
 * @ingroup QUIC_Drive
 * @brief Maintenance function for quic
 * @details Userspace is responsible for calling this periodically
 * on a frequency defined by YAWT_q_con_get_maint_config()->min_maint_interval
 * see examples for usage
 * @param now Current time (e.g., from ev_now()).
 * @note Retransmits lost frames, enforces idle timeouts, and sends keepalive
 *       PINGs. Also flushes anything still queued, but a send made outside
 *       con_rx() should call YAWT_q_con_flush_tx() instead of waiting for this
 *       timer. May free connections whose close/idle has expired, each emitting
 *       EVT_CLOSE during teardown.
 */
void YAWT_q_con_maintain(double now);

/** @ingroup QUIC_Connection
 * @brief Get the connection's current Connection ID.
 * @param con The QUIC connection.
 * @return The connection's current Connection ID.
 */
const YAWT_Q_Cid_t *YAWT_q_con_get_cid(const YAWT_Q_Context_t *con);


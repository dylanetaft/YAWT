/**
 * @file impl/quic_connection.h
 * @brief Internal QUIC connection lifecycle entry points.
 * @note Not part of the application API. Applications own a connection only
 *       through the public event interface: call YAWT_q_con_close() to begin
 *       teardown and let YAWT_q_con_maintain() reap it. EVT_CLOSE is the final
 *       callback; the connection pointer is invalid after it returns.
 */

// NOTE: The IMPL headers discourage direct access to structures and entry
// points that should be opaque to the app layer. They are not a hard
// private/public boundary; the library can also be used below the connection
// API.
#pragma once

#include "../quic_connection.h"

/**
 * @internal
 * @ingroup QUIC_Internal
 * @brief Destroy a connection immediately.
 * @details Used by the QUIC library after close/idle expiration and by tests.
 * @param con Pointer to the connection pointer. Sets *con = NULL.
 * @note SINGLE close chokepoint: emits EVT_STREAM_CLOSE for live streams and
 *       EVT_CLOSE exactly once before teardown. Idempotent against NULL.
 * @warning Not an application API. Call only outside event dispatch. If a
 *          downstream protocol slot is not clear, the connection stays
 *          registered and teardown is retried on a later maintain pass.
 */
void YAWT_q_con_free(YAWT_Q_Context_t **con);

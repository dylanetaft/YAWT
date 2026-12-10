/**
 * @file h3_fixture.h
 * @brief Test-only H3 stream fixture.
 *
 * Tests use this to feed H3 frame bytes without constructing
 * YAWT_H3_Stream_t / YAWT_Q_StreamUserData_t by hand.
 */

#pragma once
#include <stdint.h>
#include <stddef.h>
#include "h3_types.h"
#include "quic_types.h"

typedef struct H3TestStream H3TestStream;

typedef struct {
  uint64_t stream_type;
  uint64_t frame_type;
  size_t payload_len;
  const uint8_t *payload;   /* borrowed; NULL for DATA frames */
} H3TestView;

H3TestStream *h3_test_stream_new(uint64_t stream_id);
void h3_test_stream_free(H3TestStream *stream);

YAWT_H3_Error_t h3_test_feed_iov(H3TestStream *stream,
                                 const YAWT_Q_IoVec_t *iov, int iov_count,
                                 uint64_t offset, int fin, size_t *cursor);

YAWT_H3_Error_t h3_test_feed(H3TestStream *stream,
                             const uint8_t *data, size_t len,
                             uint64_t offset, int fin, size_t *cursor);

/* Parse the next frame from the chunk most recently passed to h3_test_feed*(). */
YAWT_H3_Error_t h3_test_parse_next(H3TestStream *stream, size_t *cursor);

void h3_test_view(const H3TestStream *stream, H3TestView *out);

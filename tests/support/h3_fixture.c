#include "h3_fixture.h"

#include <stdlib.h>
#include <string.h>

#include "h3.h"
#include "h3_header.h"
#include "impl/h3_types.h"
#include "impl/quic_types.h"

#define H3_FIXTURE_CHUNK 1000

struct H3TestStream {
  YAWT_Q_StreamUserData_t *sud;
  YAWT_H3_Stream_t *stream;
  YAWT_Q_Frame_Stream_t last;
  uint8_t last_data[H3_FIXTURE_CHUNK];
  bool has_last;
};

H3TestStream *h3_test_stream_new(uint64_t stream_id) {
  H3TestStream *s = calloc(1, sizeof(*s));
  if (!s) return NULL;
  s->sud = calloc(1, sizeof(*s->sud));
  s->stream = calloc(1, sizeof(*s->stream));
  if (!s->sud || !s->stream) {
    free(s->sud);
    free(s->stream);
    free(s);
    return NULL;
  }
  s->sud->stream_id = stream_id;
  s->stream->id = stream_id;
  s->stream->type = YAWT_H3_STREAM_UNASSIGNED;
  s->sud->user_data[YAWT_UD_H3] = s->stream;
  return s;
}

void h3_test_stream_free(H3TestStream *s) {
  if (!s) return;
  if (s->stream) {
    if (s->stream->hdr_buffer) ANB_blob_destroy(s->stream->hdr_buffer);
    if (s->stream->frame.hdr_buffer) ANB_blob_destroy(s->stream->frame.hdr_buffer);
    if (s->stream->frame.payload_blob) ANB_blob_destroy(s->stream->frame.payload_blob);
    if (s->stream->request_headers) YAWT_h3_header_fields_destroy(s->stream->request_headers);
    if (s->stream->response_headers) YAWT_h3_header_fields_destroy(s->stream->response_headers);
    free(s->stream);
  }
  free(s->sud);
  free(s);
}

YAWT_H3_Error_t h3_test_feed_iov(H3TestStream *s, const YAWT_Q_IoVec_t *iov,
                                 int iov_count, uint64_t offset, int fin,
                                 size_t *cursor) {
  if (!s || !iov || iov_count <= 0) return YAWT_H3_ERR_INVALID_PARAM;

  size_t out_offset = 0;
  YAWT_Err_t err = YAWT_q_encode_frame_stream(iov, iov_count, 0, H3_FIXTURE_CHUNK,
                                              s->stream->id, offset, fin,
                                              &s->last, s->last_data, sizeof(s->last_data),
                                              &out_offset);
  if (err != YAWT_Q_OK) return YAWT_H3_ERR_INVALID_PARAM;

  s->has_last = true;

  size_t local_cursor = 0;
  if (!cursor) cursor = &local_cursor;
  return YAWT_h3_parse_frame(&s->last, s->stream, cursor);
}

YAWT_H3_Error_t h3_test_parse_next(H3TestStream *s, size_t *cursor) {
  if (!s || !s->has_last) return YAWT_H3_ERR_INVALID_PARAM;
  size_t local_cursor = 0;
  if (!cursor) cursor = &local_cursor;
  return YAWT_h3_parse_frame(&s->last, s->stream, cursor);
}

YAWT_H3_Error_t h3_test_feed(H3TestStream *s, const uint8_t *data, size_t len,
                             uint64_t offset, int fin, size_t *cursor) {
  YAWT_Q_IoVec_t iov = { .buf = data, .len = len };
  return h3_test_feed_iov(s, &iov, 1, offset, fin, cursor);
}

void h3_test_view(const H3TestStream *s, H3TestView *out) {
  memset(out, 0, sizeof(*out));
  if (!s || !s->stream) return;
  out->stream_type = s->stream->type;
  out->frame_type = s->stream->frame.type;
  out->payload_len = s->stream->frame.payload_len;
  out->payload = s->stream->frame.payload_blob
                     ? ANB_blob_data(s->stream->frame.payload_blob)
                     : NULL;
}

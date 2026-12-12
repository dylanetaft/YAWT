# Memory Safety Findings

Date: 2026-12-10

Scope: pointer-bearing structs in `include/quic_types.h`, `include/h3_types.h`,
`include/wt_types.h`, and their `include/impl/` counterparts; QUIC/H3/WT
dispatch and teardown paths.

Method: manual review plus `clang --analyze` and `gcc -fanalyzer` over
`src/*.c`. The review itself changed no code; the follow-up fix is recorded in
Status below. Line numbers are from the tree at review time unless noted.

## Status (follow-up fixes, 2026-12-10 and 2026-12-11)

Implemented:

- **2.1 is fixed.** `YAWT_q_con_stop_sending()` no longer touches the reorder
  slab, so it is safe from inside an `EVT_STREAM` handler. The slab is now
  reclaimed by one maintain pass, `_maint_drop_dead_rx()`, which drops items
  for streams whose RX half is terminal, closed, or reaped.
  `_drain_stream_rx()` pops the delivered item and stops when RX became
  terminal in the handler. This also removes the `ANB_slab_pop_item()`
  double-decrement that could reset the slab and discard another stream's
  buffered frames.
- **Reentrant `YAWT_q_con_maintain()` is ignored** via the file-static
  `_guard_maintain`. It is file scope, not per-connection, because the walk
  over `_hash_cid` is global; a nested pass could free the outer pass's cached
  `tmp`. `tx_draining` was renamed to `guard_tx_draining` to mark it as a
  reentrancy guard.
- **`_stream_fc_block()` no longer suppresses `STREAM_DATA_BLOCKED` after
  FIN_SENT.** A FIN does not stop the queued tail, which can still be
  flow-control blocked. The new `_stream_tx_must_not_send()` covers only
  `RESET_SENT` and `STOPPED_RECEIVED`.
- **2.2 is fixed by the API boundary.** `YAWT_q_con_free()` is still the
  internal teardown chokepoint, but its declaration moved from
  `quic_connection.h` to `impl/quic_connection.h`. Applications use
  `YAWT_q_con_close()` and let `maintain()` reap; the library's four call
  sites all run outside event dispatch, so no runtime dispatch guard is
  needed.
- **2.3 is fixed.** `close_events_sent` is set before the close events are
  dispatched, so a teardown retry after a downstream slot leak does not replay
  `EVT_STREAM_CLOSE`/`EVT_CLOSE`. `_maint_kill()`'s return value is documented
  as "stop processing", not "freed".

Still open: 1.1–1.7, 2.4, 2.5.

## Summary

The normal teardown order is mostly sound: H3/WT contexts are created on
`EVT_CONNECTED`, per-stream slots are cleared on `EVT_STREAM_CLOSE`, and the
contexts are destroyed on `EVT_CLOSE` before `con_free` releases the slabs.

The remaining risk is concentrated in three areas:

1. A few unchecked allocations/initializers that can produce null dereferences.
2. `YAWT_q_con_free()` can return without freeing and can emit `EVT_CLOSE`
   more than once if a downstream slot is not cleared.
3. Several long-lived pointer and event-parameter lifetimes are only implicit.

The `stop_sending` use-after-free that was the main runtime hazard is fixed;
see Status above.

---

## 1. Confirmed null dereferences / out-of-bounds access

### 1.1 Unchecked `peer_addr` allocation

- Location: `src/quic_connection.c:466-467`
- Code:

```c
con->peer_addr.addr = malloc(info->peer_addr.len);
memcpy(con->peer_addr.addr, info->peer_addr.addr, info->peer_addr.len);
```

- Problem: `malloc()` is not checked. On allocation failure the following
  `memcpy()` writes through `NULL`.
- Fix: check the result and fail `YAWT_q_con_create()` cleanly, releasing the
  partially built connection.

### 1.2 `_h3_conn_create()` result is not checked

- Location: `src/h3.c:864-865`
- Code:

```c
YAWT_H3_Context_t *h3 = _h3_conn_create(con);
h3->local_settings = calloc(1, sizeof(YAWT_H3_Settings_t));
```

- Problem: `_h3_conn_create()` returns `NULL` when its `calloc()` fails, then
  `h3->local_settings` is dereferenced immediately.
- Fix: check `h3` and return `YAWT_H3_ERR_INVALID_PARAM` or an allocation
  error instead of continuing.

### 1.3 `YAWT_wt_send_datagram()` accepts `NULL` data

- Location: `src/wt.c:514, 528-529`
- Code:

```c
size_t total_len = varint_sz + len;
...
if (len > 0) {
  memcpy(buf + varint_sz, data, len);
}
```

- Problem: `data == NULL` with `len > 0` dereferences null. Also,
  `varint_sz + len` can overflow `size_t`, producing a short allocation
  followed by a large copy.
- Fix: reject `!data && len > 0` and guard the addition against overflow.

### 1.4 `YAWT_h3_webtrans_accept()` calls an optional handler

- Location: `src/h3.c:1425`
- Code:

```c
h3->app_handler(h3, YAWT_H3_EVT_WT_UPGRADE, param);
```

- Problem: unlike `YAWT_h3_on_event()`, this public entry point does not check
  that an application handler is installed. Calling it before
  `YAWT_h3_set_event_handler()` is a null function-pointer call.
- Fix: guard with `if (h3->app_handler)` or return
  `YAWT_H3_ERR_NO_APP_HANDLER`.

### 1.5 User-data slot index is not bounds-checked

- Location: `src/quic_connection.c:676-682`
- Code:

```c
void YAWT_q_con_set_user_data(YAWT_Q_Context_t *con, YAWT_Q_UserDataSlot_t slot, void *p) {
  if (con) con->user_data[slot] = p;
}

void *YAWT_q_con_get_user_data(YAWT_Q_Context_t *con, YAWT_Q_UserDataSlot_t slot) {
  return con ? con->user_data[slot] : NULL;
}
```

- Problem: an out-of-range `slot` writes or reads past `user_data[]`.
- Fix: reject `slot < 0 || slot >= YAWT_UD_COUNT` (return `NULL` on get, no-op
  on set).

### 1.6 `YAWT_q_con_get_cid(NULL)` dereferences

- Location: `src/quic_connection.c:2944-2945`
- Problem: the accessor has no null guard. Minor, but it is a public API.
- Fix: document non-null, or return `NULL` and update callers/logging.

### 1.7 Event-parameter null checks are inconsistent

- `YAWT_h3_on_event()` checks `sud` on `EVT_STREAM` but not `chunk`
  (`src/h3.c:920-925`), then dereferences `chunk->stream_id` and
  `chunk->data_len`.
- `YAWT_h3_on_event()` and `YAWT_wt_on_event()` dereference `sud` on
  `EVT_STREAM_CLOSE` without a null check (`src/h3.c:899-902`,
  `src/wt.c:330-333`).
- These are safe for library-generated events but not for direct calls with a
  malformed `YAWT_Q_EventParam_t`.

---

## 2. Use-after-free and reentrancy hazards

### 2.1 `stop_sending` from `EVT_STREAM` can free the frame being delivered

- Location (at review time): `src/quic_connection.c:1003-1008` and
  `src/quic_connection.c:104-114`, `2670-2671`
- Sequence:
  1. `_drain_stream_rx()` gets `f` from a `YAWT_Q_Frame_BufferedStream_t` in
     `con->stream_rx`.
  2. It calls `_event_handler()` with `param.P_EVT_STREAM.frame = f`.
  3. The app calls `YAWT_q_con_stop_sending(con, stream_id, ...)` for the same
     stream.
  4. `_drop_stream_buffered()` iterates `con->stream_rx` and pops every item
     for that stream, including the item currently being delivered.
  5. The handler's `frame` pointer and the outer slab iterator are now stale.
     After the handler returns, `_drain_stream_rx()` calls
     `ANB_slab_pop_item()` on an already-popped item.
- Impact: use-after-free of the frame data, plus slab count corruption.
  `ANB_slab_pop_item()` does not check whether an item is already deleted, so
  the second pop decremented `count` again; if that reached zero while other
  items were live, the slab reset and discarded them.
- Resolution: `_drop_stream_buffered()` was removed. `stop_sending()` only
  sets `STOPPED_SENT`. `_drain_stream_rx()` pops the delivered item and breaks
  when `_stream_should_rx()` is false, so a handler cannot pop the item under
  the iterator. `_maint_drop_dead_rx()` reclaims every buffered frame whose
  stream is terminal, closed, or reaped on the next maintain pass.

### 2.2 `YAWT_q_con_free()` is unsafe from inside callbacks

- `_drain_stream_rx()` uses `con`/`sud` after `_event_handler()`
  (`src/quic_connection.c:1006-1015`).
- `_maint_retire_streams()` uses `con` after `_stream_close_event()`
  (`src/quic_connection.c:2910-2927`).
- `YAWT_q_con_free()` itself uses `c` after the `EVT_CLOSE` handler
  (`src/quic_connection.c:582-628`).
- If an application calls `YAWT_q_con_free()` from any of those callbacks, the
  library continues with freed memory; calling it from `EVT_CLOSE` can
  double-free.
- Fix: either add an in-callback depth guard and defer the free until the
  dispatch returns, or document the restriction and add an assertion.
- Resolution: the declaration moved to `impl/quic_connection.h`, so the
  public header no longer exposes a way to free a connection. Applications
  must call `YAWT_q_con_close()`; the actual free happens later in
  `YAWT_q_con_maintain()`. The library's own `con_free` call sites
  (`con_connect` failure and `_maint_kill`) are outside event dispatch.
  Reentrant `YAWT_q_con_maintain()` is still ignored (`_guard_maintain`).

### 2.3 `con_free` can leave the connection alive and emit `EVT_CLOSE` twice

- Location: `src/quic_connection.c:584-613`
- Behavior:
  1. `con_free` emits `EVT_STREAM_CLOSE` for live streams.
  2. It emits `EVT_CLOSE`.
  3. If any H3/WT connection or stream slot is still non-null, it logs an
     error, resets `closing_at`, and returns **without freeing**.
- Consequences:
  - The connection remains registered in `_hash_cid` and can still receive
    packets after the app has seen `EVT_CLOSE`.
  - A later maintenance pass calls `con_free` again and emits `EVT_CLOSE`
    again, contradicting the documented "exactly once" contract.
  - `_maint_kill()` returns `1` ("freed") even when `con_free` did not free
    (`src/quic_connection.c:2745-2746`, `2757-2758`).
- This path is only reached when the application fails to forward
  `EVT_CLOSE`/`EVT_STREAM_CLOSE` to H3/WT, but the library currently neither
  enforces nor documents that requirement at this point.
- Fix options:
  - Add a `close_event_sent` flag and skip re-emitting events on retries.
  - Make `_maint_kill()` report whether `*con == NULL`.
  - Decide whether a downstream leak should block teardown forever, be
    force-freed with a loud error, or be treated as a contract violation.
- Resolution: `close_events_sent` is set before the close events are
  dispatched and checked on every `con_free` entry. A retry after a downstream
  leak now only re-checks the slots; it does not replay the events.
  `_maint_kill()` keeps returning `1` for "stop processing" (the connection may
  still be registered), and its comment now says so. A leaked downstream slot
  still parks the connection until the app clears it; the library logs the
  slot every retry.

### 2.4 Buffered-frame self-pointers are invalidated by slab growth

- `YAWT_Q_Frame_BufferedStream_t.frame.data` is set to `buf->data`
  (`src/quic_connection.c:1392`).
- `YAWT_Q_Frame_BufferedCrypto_t.frame.crypto.data` is set to `buf->data`
  (`src/crypt.c:1069`).
- `ANB_slab_alloc_item()` may grow/reallocate the slab; `slab.h` explicitly
  warns that previously returned data pointers may be invalidated.
- Current status:
  - `_drain_stream_rx()` re-points `f->data = bf->data + skip` before
    delivery, so the current stream path is safe.
  - `_drain_crypto_buf()` uses `buffered->data + skip`, so the current crypto
    path is safe.
- Risk: any future access to `frame.data`/`frame.crypto.data` after a growth
  is a latent use-after-free.
- Fix options:
  - Store an offset instead of a self-pointer, or
  - Remove the self-pointer entirely and always derive the data pointer from
    the containing slab item at the point of use.

### 2.5 Stream-level `YAWT_UD_APP` slot ownership is ambiguous

- `_stream_free()` frees `sud->user_data[YAWT_UD_APP]`
  (`src/quic_connection.c:904-909`).
- The connection-level `YAWT_UD_APP` slot is not freed by QUIC; the docs say
  the app owns `YAWT_q_con_set_user_data()` values.
- If an application frees its per-stream APP data on `EVT_STREAM_CLOSE` and
  does not set the slot to `NULL`, QUIC will free it again at reap.
- Fix: either document that QUIC owns and frees the stream-level APP slot, or
  stop freeing it and require the app to clear/free on `EVT_STREAM_CLOSE`.

---

## 3. Long-lived pointers and ownership rules

This is the material that should feed a dedicated `docs/LIFECYCLES.md`.

### 3.1 QUIC connection

| Field | Owner | Lifetime / invalidation |
|---|---|---|
| `YAWT_Q_Context_t.crypto` | QUIC | Created in `con_create`, freed in `con_free`. `con_create` currently does not fail if initialization returns `NULL`. |
| `recv_buffer`, `tx_buffer`, `stream_rx` | QUIC | Created in `con_create`, freed in `con_free`. |
| `streams.userdata` | QUIC | Entries allocated lazily; freed at stream reap or `con_free`. |
| `endpoint_user_data` | Application | Opaque; must remain valid while the connection exists. |
| `peer_addr.addr` | QUIC | Owned copy, freed in `con_free`. |
| `retry_token` | QUIC | Owned, freed in `con_free`. |
| `user_data[]` | Mixed | H3/WT own their contexts and clear their slots on `EVT_CLOSE`; APP slot ownership should be documented. |

### 3.2 QUIC stream

| Field | Owner | Lifetime / invalidation |
|---|---|---|
| `YAWT_Q_StreamUserData_t.user_data[YAWT_UD_QUIC]` | QUIC | Freed at reap or `con_free`. |
| `user_data[YAWT_UD_H3]` | H3 | Freed on `EVT_STREAM_CLOSE`; must be set to `NULL`. |
| `user_data[YAWT_UD_WT]` | WT | Freed on `EVT_STREAM_CLOSE`; set to the WT sentinel or `NULL`. |
| `user_data[YAWT_UD_APP]` | Ambiguous | Currently freed by `_stream_free()`; see 2.5. |
| `YAWT_Q_Stream_t` fields | QUIC | No owned pointers; freed with the stream entry. |

### 3.3 H3

| Field | Owner | Lifetime / invalidation |
|---|---|---|
| `YAWT_H3_Context_t.qcon` | Borrowed | Valid while the QUIC connection is alive; do not retain the H3 context after `EVT_CLOSE`. |
| `local_settings`, `peer_settings` | H3 | Freed in `_h3_conn_destroy()`. |
| `YAWT_H3_Stream_t.hdr_buffer` | H3 | Freed in `_h3_stream_destroy()`. |
| `request_headers`, `response_headers` | H3 | Freed in `_h3_stream_destroy()`; the app must not destroy them. |
| `frame.hdr_buffer`, `frame.payload_blob` | H3 | Per-frame; payload blob is reset after dispatch, header buffer persists for reuse. |
| `YAWT_H3_HeaderFields_t.slab` | H3 | Owned by the header section; destroy only sections you created. |
| `YAWT_H3_Header_Field_t.name/value` | Borrowed | Point into slab memory; valid while the section is alive. |

### 3.4 WebTransport

| Field | Owner | Lifetime / invalidation |
|---|---|---|
| `YAWT_WT_Context_t.qcon` | Borrowed | Valid while the QUIC connection is alive; do not retain the WT context after `EVT_CLOSE`. |
| `sessions` | WT | Fixed-size pool allocated in `_wt_conn_create()`, freed in `_wt_conn_destroy()`. |
| `YAWT_WT_Session_t.capsule_parser` | WT | Embedded; its buffered pointers are transient. |
| `YAWT_WT_Stream_t.session` | Borrowed | Points into the fixed `sessions` pool; valid until WT context destroy. Stream metadata is destroyed before the pool. |
| `YAWT_WT_Stream_t.hdr_buffer` | WT | Freed in `_wt_sud_destroy()`. |

### 3.5 Other borrowed/transient pointers

| Pointer | Validity |
|---|---|
| `YAWT_Q_PeerAddr_t.addr` in `EVT_TX` | Borrowed for the callback. |
| `P_EVT_TX.buf` | Borrowed for the callback. |
| `P_EVT_STREAM.frame` | Borrowed for the callback; may point into the input datagram or the reorder slab. |
| `P_EVT_STREAM.stream_ud` | Valid during the callback; tombstone after `EVT_STREAM_CLOSE`, freed at reap. |
| `P_EVT_HEADERS.headers` | H3-owned; lives until stream close, not just the callback. |
| `P_EVT_SETTINGS.settings` | H3-owned; do not free. |
| `P_EVT_DATA.data` | Borrowed for the callback. |
| WT capsule/datagram payloads | Point into the capsule parser or input buffer; invalid after the next feed. |
| `YAWT_Q_Packet_t.payload/raw/token` | Borrow into the input datagram buffer. |
| Parsed frame `data`/`token`/`reason_phrase` pointers | Borrow into the input datagram buffer. |
| `YAWT_Q_Frame_BufferedStream_t.frame.data` | Self-pointer into `bf->data`; invalidated by slab growth. |
| `YAWT_Q_Frame_BufferedCrypto_t.frame.crypto.data` | Self-pointer into `bf->data`; invalidated by slab growth. |
| `YAWT_Q_IoVec_t.buf` | Borrowed for the call; `send_stream` copies it. |
| `YAWT_Q_Endpoint_t.cred` | Must outlive every connection created from the endpoint. |
| `YAWT_Q_Endpoint_t.user_data` | Opaque; must remain valid while connections exist. |

---

## 4. Event-contract gaps

1. **`EVT_TX` can carry `con == NULL`.**
   Stateless Retry and INVALID_TOKEN emission call
   `_event_handler(NULL, YAWT_Q_EVT_TX, param)`
   (`src/quic_connection.c:1798, 1862`). The handler type does not document
   that `con` may be `NULL`.

2. **`P_EVT_HEADERS.headers` is not just callback-scoped.**
   It points at `stream->request_headers`, which lives until stream close. The
   generic event-param warning says pointers are valid only during the handler,
   but this one persists. The app must not destroy it.

3. **`P_EVT_SETTINGS.settings` is H3-owned.**
   It is freed with the H3 context; the app must not free it.

4. **`stream_ud` must not be retained.**
   After `EVT_STREAM_CLOSE` it is a QUIC-only tombstone and is freed at reap.

5. **H3/WT contexts must not be retained after `EVT_CLOSE`.**
   `_h3_conn_destroy()` and `_wt_conn_destroy()` free them during the close
   dispatch.

6. **Header sections from events must not be destroyed.**
   `YAWT_h3_header_fields_destroy()` is public; destroying
   `P_EVT_HEADERS.headers` causes a later double-free in
   `_h3_stream_destroy()`.

7. **`YAWT_WT_Session_t *` passed to the WT handler is borrowed.**
   It points into the WT context's session pool and is invalid after WT context
   destruction.

---

## 5. Suggested priority

### P0 — memory safety

- ~~Fix the `stop_sending`/`EVT_STREAM` reentrancy (2.1).~~ Fixed; see Status.
- ~~Fix `con_free` exactly-once and `_maint_kill()`'s return value (2.3).~~
  Fixed; see Status.
- Fix the confirmed null dereferences in 1.1–1.4.

### P1 — lifetime hardening

- Decide and enforce APP slot ownership (2.5).
- Remove or harden the buffered self-pointers (2.4).
- Make `con_create` fail cleanly on credential/crypto/peer-address allocation
  failure (1.1 and 1.7).
- Add bounds checks to the user-data slot accessors (1.5).

### P2 — documentation and tests

- Write `docs/LIFECYCLES.md` from section 3 and the event rules in section 4.
- Add `@warning`/ownership notes to the affected headers.
- Add regressions:
  - `stop_sending` from `EVT_STREAM` on the same stream.
  - Stateless `EVT_TX` with `con == NULL`.
  - `NULL` credential and `NULL` datagram inputs.
  - An ASan/UBSan test run of the existing suite.

---

## 6. Static-analysis notes

Commands used (read-only):

```sh
clang --analyze -DYAWT_ENABLE_LOGGING -DYAWT_LOG_LEVEL=0 \
  -Iinclude -isystem build/install/include \
  -isystem build/install/include/uthash src/*.c
```

```sh
gcc -fanalyzer -DYAWT_ENABLE_LOGGING -DYAWT_LOG_LEVEL=0 \
  -Iinclude -isystem build/install/include \
  -isystem build/install/include/uthash -c src/*.c
```

Results:

- `gcc -fanalyzer` flagged the unchecked `peer_addr` allocation
  (`src/quic_connection.c:467`) and the unchecked `_h3_conn_create()` result
  (`src/h3.c:865`).
- `clang --analyze` reported no additional null/UAF findings in the core
  files; it only reported dead-store warnings.
- The `stop_sending`/`EVT_STREAM` and `con_free` reentrancy issues are logical
  lifetime bugs that static analyzers do not catch because they depend on the
  application calling back into the API from an event handler.

# YAWT C bugs found and addressed

This note is for Dylan's review. It lists C-library bugs in YAWT
(`~/projects/YAWT`) that we have evidence for: either from the Nov 2026
Rust-port review (Localserver-dev and Dylan), or from git history of the C
tree (mostly Dylan, March–July 2026).

**Status as of 2026-11-28.** #1 (`89bf383`, frame types missing from the
parser), #12 (`b820d75`, the §4.1 hard-limit checks now run before any
auto-raise; harness in `5b3e6b1`), #37 (`298e214`, the error code for an unknown
frame type), #8 (`8685bd6`), #7 (`a1eed7d`), #14 (`389ac6d`, retransmit backoff
cap), and #13 (`d728f71`, BLOCKED events retagged to RX) are fixed in C on
`main`. Only #12 is local until pushed. The other Rust-port items below are still
open in C unless this note says otherwise. Many of those were fixed only in the
Rust port (`~/projects/YAWT/rust`).

Sources: conversation notes from Nov 20–27, 2026; `docs/rust-port/quic-layer-design.md`
(Nov 20); `rust/FLOW_CONTROL.md` (Nov 22); `grok_findings.md` (June 26);
`git log` / `git show` on `src/`, `include/`, `tests/`, and `examples/`.
Only items with that evidence are listed. Uncertain items are marked
**unverified**. Missing features (congestion control, Retry, key update,
connection migration, QPACK dynamic table, ACK ranges) are documented
limits, not bugs, and are left out.

Severity is a review judgment, not a formal rating: **high** means crash,
interop failure, or a security/RFC MUST; **medium** means stalled
connections, incorrect accounting, or a hostile-peer gap; **low** means
API/event mistakes or narrow edge cases.

---

## Summary

| # | Area / file | Bug | Severity | Status | Commit or reference |
|---|-------------|-----|----------|--------|---------------------|
| 1 | QUIC `src/quic.c` | `YAWT_q_parse_frame` has no cases for ACK_ECN, NEW_TOKEN, STREAMS_BLOCKED, or RETIRE_CONNECTION_ID | High | Fixed in C: all four parse and dispatch; ACK_ECN's ACK is processed, its ECN counts ignored | `89bf383` |
| 2 | QUIC `src/quic_connection.c` | Stream metadata is never freed; `MAX_STREAMS` is never sent; no RX `STREAM_LIMIT_ERROR` | High | Fixed in C: lazy local metadata, eager peer-range materialization, close-time `MAX_STREAMS`, final-size credit, configurable tombstone/reap (default 10s, at least 2×srtt), RX `STREAM_LIMIT_ERROR`. Direction/frame-state policing omitted; local-ID `STREAM_STATE_ERROR` held | `tests/test_stream_lifecycle.c`; Design §6.1 #5; t13s1 |
| 3 | QUIC `_drain_tx` | Send gate holds *all* STREAM frames once total queued bytes exceed the window | Medium | Fixed in C: per-frame admission against `tx_sent_offset`; honest over-window cases in `test_fc_limits.c` | Design §6.1 #6; t13s1; `FLOW_CONTROL.md` §4.4 |
| 4 | QUIC stats | Flow-control and anti-amplification counters shared the same fields, and were zeroed at address validation | Medium | Fixed in C (`6cd7b46`): split into `fc_rx_bytes`/`fc_tx_bytes` (§4.5 stream bodies, never reset); reset deleted at the completion seam; `test_fc_limits.c` counter case. The companion `amp_*` wire meter was later removed by #5 | `6cd7b46` |
| 5 | QUIC `_drain_tx` | Anti-amplification is log-only ("TEMPORARILY DISABLED") | High | Closed — not applicable: §8.1 enforced structurally by mandatory Retry (server con born `ADDR_VALIDATED`); `amp_*` meters and log-only stub removed | Design §6.1 #8; t13s1 |
| 6 | TLS `src/crypt.c` | ChaCha20-Poly1305 header protection uses AES-128 | High | Fixed in C: HP cipher selected from the negotiated AEAD; ChaCha20 uses GnuTLS raw `CHACHA20_32` with the RFC 9001 sample layout; A.2/A.5 vectors in `tests/test_crypto_hp.c` | Design §3.3 / §6.1 #9; t33s2; `_hp_cipher_for_aead` |
| 7 | QUIC `_pn_is_acked` | `largest_ack - first_ack_range` can underflow | Medium | Fixed in C | `a1eed7d` |
| 8 | QUIC `YAWT_q_con_rx` | `YAWT_q_con_create()` result is used before the NULL check | High | Fixed in C | `8685bd6` |
| 9 | QUIC `YAWT_q_cid_set` | CIDs longer than 20 bytes are truncated instead of rejected | Low | Fixed in C: `cid_set` rejects (`CID_TOO_LONG`) leaving dst untouched; create/update/crypto-init guard; `NEW_CONNECTION_ID` illegal value splits from truncation, closes `PROTOCOL_VIOLATION`; `tests/test_cid.c` + frame-parse cases | `29f9c39` |
| 10 | QUIC transport params | Peer transport parameters are not validated: CID binding, duplicates, and out-of-range values (RFC 9000 §7.3/§18.2) | Medium | Fixed in C: `YAWT_q_crypto_decode_transport_params()` validates CID binding, duplicates, exact-varint value lengths, and §18.2 ranges; `tests/test_transport_params.c` | Design §6.1 #12 |
| 11 | QUIC flow control | Receive window grows from `rx_highest`, not delivered `rx_next`, so loss can fill the reorder cap and close an honest peer with `PROTOCOL_VIOLATION` | High | Fixed in C (uncommitted): growth from delivered `rx_next`, reorder cap is absolute `ANB_slab_size` (does not grow), advertised credit clamped to delivered + credit cap (16 MiB conn / 8 MiB stream). Credit stays highest-offset. Not Rust's window state machine | `tests/test_fc_limits.c` loss case; `FLOW_CONTROL.md` |
| 12 | QUIC flow control | Auto-raise runs before the hard limit check, so an overshoot can be forgiven | Medium | Fixed in C: §4.1 checks now run before any limit growth, covered by `tests/test_fc_limits.c` | `b820d75` |
| 13 | QUIC events | `DATA_BLOCKED` / `STREAM_DATA_BLOCKED` are reported as the TX side with the send counters | Low | Fixed in C: BLOCKED events are now `*_RX` with our advertised limit and RX counters; preemptive send checks keep `*_TX`. Not an RFC violation; wire behavior was already correct | `d728f71` |
| 14 | QUIC `_maint_retransmit` | Hitting `retransmit_max` stopped retries and left the connection open | Medium | Fixed in C: backoff caps at 4s and retries continue; idle timeout reaps a silent peer. Not Rust's close. | Design §6.1 #10; `FLOW_CONTROL.md` §4.4 |
| 15 | H3 client / QPACK | `h3_client` against rfc-editor died mid-download with `PROTOCOL_VIOLATION` (framing / QPACK) | High | Verified fixed in C: live rfc-editor fetch 2026-11-30, 3/3 clean (200, full body, no violation) | `grok_findings.md`; t60s1, t61s2; fixed by #31–#36 |
| 16 | QUIC PN / RFC 9000 §12.3 | Packet number 0 was discarded as a duplicate; later, only a high-water mark was kept so reordered PNs were dropped | High | Fixed in C | `eb73b0c`, `4de14ff`, `e30c5aa` |
| 17 | QUIC frames | PING was not allowed in Initial or Handshake packets | Medium | Fixed in C | `ba50161` |
| 18 | QUIC flow control | Initial per-stream limits mixed up local vs remote / bidi vs uni | Medium | Fixed in C | `852a4dd`, `0f43c7e` |
| 19 | QUIC flow control | Credit was not consistently metered by highest offset (retransmits could be counted again) | Medium | Fixed in C | `b78690e`, `71572dc` |
| 20 | QUIC STREAM reassembly | Overlapping / repacketized STREAM frames were not trimmed to the delivery cursor | Medium | Fixed in C | `120ded4` |
| 21 | TLS/QUIC CRYPTO | Out-of-order CRYPTO frames were not buffered, then drain missed fragments earlier in the queue | High | Fixed in C | `43dbfa4`, `2ff7039` |
| 22 | QUIC / TLS PN | AEAD nonce used the truncated packet number instead of the reconstructed full PN | High | Fixed in C | `54cebde` |
| 23 | QUIC handshake | Handshake-level frames kept retransmitting after those keys were discarded | Medium | Fixed in C | `852a4dd` |
| 24 | QUIC / H3 | `encode_frame_stream` failed on a header-only uni-stream (stream-type prefix consumed the whole chunk) | Medium | Fixed in C | `0d92e08` |
| 25 | QUIC ACKs | ACK `first_ack_range` claimed the whole prefix `0..largest_ack`, over-acking gaps | High | Fixed in C (now acks only `largest_ack`; still no multi-range ACKs) | `0f42968` |
| 26 | TLS `src/crypt.c` | TLS 1.3 middlebox compatibility mode was not disabled (RFC 9001 §8.4) | High | Fixed in C | `6eb00ce` |
| 27 | TLS transport params | `disable_active_migration` and ClientHello vs EncryptedExtensions direction were wrong | Medium | Fixed in C | `caac716` |
| 28 | TLS handshake | GnuTLS client handshake / transport-parameter encoding issue found while bringing the client up | Medium | Fixed in C | `2d81deb` |
| 29 | QUIC padding | Initial packet length / PADDING handling disagreed with peers that set a shorter length | Medium | Fixed in C | `d0761f3` |
| 30 | QUIC streams / PN | Missing RFC 9000 §4.5 final-size checks; packet numbers were not 64-bit; no close at 2^62−1 | Medium | Fixed in C | `2d91166` |
| 31 | H3 QPACK `src/qpack.c` | Prefix-integer / static-table bit packing on encode was wrong | High | Fixed in C | `40af3bf` |
| 32 | H3 headers | Field names were not forced lowercase on the wire (RFC 9114 §4.1.2 / §4.2) | Medium | Fixed in C | `b16eb2e` |
| 33 | H3 / QUIC stream IDs | H3 hardcoded control/QPACK stream IDs and `YAWT_q_con_next_stream_id` could disagree | Medium | Fixed in C | `09bfee3` |
| 34 | H3 buffering | Reusing a payload blob across H3 frames was unsafe; later reverted and reworked | Medium | Fixed in C (revert + follow-up buffering patches) | `7723b5d`, `c55f412`, `82363bf` |
| 35 | WT `src/h3.c` | WT signal was encoded as a raw byte, not a varint | High | Fixed in C | `d33c501` |
| 36 | WT capsules `src/wt.c` | `CLOSE_SESSION` application error code was parsed as a varint; draft-15 §6 says 32-bit big-endian | High | Fixed in C | `09bfee3` |
| 37 | QUIC `src/quic.c` | A frame of unknown type closed with `PROTOCOL_VIOLATION`; RFC 9000 §12.4 requires `FRAME_ENCODING_ERROR` | High (MUST) | Fixed in C: `FRAME_ENCODING_ERROR`, reporting the offending frame type (§19.19) | `298e214` |
| 38 | QUIC `src/quic_connection.c` | In a multi-chunk write, every STREAM frame after the first carries twice its intended offset, so the stream never reassembles | High | Fixed in C: encoder base hoisted above the chunking loop, covered by `tests/test_fc_limits.c` | `31c0b99` |
| 39 | QUIC `src/quic_connection.c` | The client's own odcid entry in the process-wide `_hash_odcid` shadows the server connection's identical key, so one process cannot host both ends of a connection | High | Fixed in C (`d031d72`), later simplified (uncommitted): mandatory Retry removed the need for `_hash_odcid`, so `YAWT_Q_CidKey_t`/`generation`/`con_listen`/`parent` were replaced by `_hash_cid`-only lookup on locally minted 20-byte CIDs plus `YAWT_Q_Endpoint_t` role gating; `tests/test_fc_limits.c` keeps both single-process coexistence cases | `d031d72` |
| 40 | QUIC `src/quic_connection.c` | Server Initial with a zero-length SCID fails `initial_source_connection_id` TP validation with `TRANSPORT_PARAMETER_ERROR` | Medium | Fixed in C (uncommitted): record and adopt peer's first Initial SCID regardless of length (§5.1 / §7.2 / §7.3); `tests/test_retry.c` | RFC 9000 §5.1 / §7.2 / §7.3 |
| 41 | QUIC `src/quic_connection.c`, `src/crypt.c` | Client accepted a Retry after already processing a server Initial (§17.2.5.2), and server did not discard subsequent Initials with a changed SCID (§7.2) | High | Fixed in C (uncommitted): discard Retry once `YAWT_q_crypto_peer_initial_scid_seen()` is set; discard changed-SCID Initials on cleartext SCID before unprotect on both sides without pinning on failed AEAD; `tests/test_retry.c` | RFC 9000 §7.2 / §17.2.5.2 |
| 42 | QUIC `src/crypt.c`, `src/quic_connection.c` | Client Initial key derivation rejected `<8`-byte Retry SCIDs (§17.2.5 / RFC 9001 §5.2), while server Retry ingress and token-open accepted `<8`-byte client Initial DCIDs (§7.2) | Medium | Fixed in C (uncommitted): `YAWT_q_crypto_derive_initial_keys` accepts 0–20 byte CIDs; server discards first Initials with `dest_cid.len < 8` and `retry_token_open` rejects `odcid.len < 8`; `tests/test_retry.c` | RFC 9000 §7.2 / §17.2.5; RFC 9001 §5.2 |
| 43 | QUIC `src/quic_connection.c` | Client `YAWT_q_con_rx` had no role gate: unknown-DCID Initials entered the server Retry / accept path, clients applied the server `<1200`-byte discard rule, and NULL/empty `peer_addr` could seal an unbound Retry token | High | Fixed in C (uncommitted): `YAWT_Q_Endpoint_t` gates `<1200` discard, Retry/accept, and connection lookup by role; `con_rx` requires valid `ep` and non-empty `peer_addr` and returns `YAWT_Err_t`; `tests/test_retry.c` | RFC 9000 §8.1.4 / §14.1 |
| 44 | QUIC `src/quic_connection.c` | Server connection created from a valid Retry token whose Initial fails AEAD kept `stats.last_rx == 0`, so idle timeout never reaped it; `_maint_ping` could also fire before handshake completion | Medium | Fixed in C (uncommitted): `YAWT_q_con_create` arms `stats.last_rx = now` at birth; `_maint_ping` requires `last_tx != 0` and handshake completion; `tests/test_retry.c` | `tests/test_retry.c` |

Rust-only fuzz bugs found after stream freeing was added (local-stream
resurrection, `8768142`; a finished HTTP/3 stream treated as a pending
WebTransport session, `6c9f02d`) are **not** listed above. C never frees
stream metadata, so the first cannot occur there. The second was not
confirmed in C.

---

## A. Found during the Rust port (November 2026)

These came out of the C review in `quic-layer-design.md`, Phase 1–3 work,
and the bulk-throughput / flow-control discussion. They were fixed in Rust
when they fell inside a port phase, or written up and left for later. **None
of them were patched in C.**

### QUIC

#### 1. Parser drops several legal frame types

**Symptom.** A packet that contains `ACK_ECN` (0x03), `NEW_TOKEN` (0x07),
`STREAMS_BLOCKED` (0x16 / 0x17), or `RETIRE_CONNECTION_ID` (0x19) is rejected
and **the connection closes**, not merely the packet dropped: the parser's
`default:` set `YAWT_Q_ERR_INVALID_PACKET` and `YAWT_q_con_rx` maps every frame
error to `YAWT_q_con_close(con, PROTOCOL_VIOLATION)`
(`quic_connection.c:1462-1465`). `ACK_ECN` is the one most likely to break
interop: any peer with ECN enabled can answer a Handshake packet with 0x03
instead of 0x02, and that alone ended the connection. (`curl` / ngtcp2 against
`h3_server` happened to use plain ACKs, because YAWT never marks ECT
codepoints, so the in-tree integration test does not cover this path.)

**Root cause.** `YAWT_q_parse_frame` in `src/quic.c` defines those types in
`include/quic_types.h` but the parse `switch` had no cases for them. They
fell into `default:` and set `YAWT_Q_ERR_INVALID_PACKET`. Confirmed still
present (the switch ended at `STREAM_DATA_BLOCKED`, then `default`).

**Fix** (`89bf383`). C now parses and dispatches all four:

- `ACK_ECN` shares one parse branch with `ACK` (the struct nests
  `YAWT_Q_Frame_ACK_t ack;` plus three counts), so the §19.3.1 range-underflow
  guard from #7 applies to 0x03 as well as 0x02. The dispatcher runs the same
  `_process_ack`, because an unprocessed ACK never retires sent frames. The ECN
  counts are consumed so the next frame in the packet parses, and otherwise
  dropped — ECN itself stays out of scope.
- `NEW_TOKEN` parses with the §19.7 empty-token `FRAME_ENCODING_ERROR` check; a
  client ignores it (no resumption store), a server treats it as
  `PROTOCOL_VIOLATION`.
- `STREAMS_BLOCKED` (0x16 / 0x17) parses and logs; reacting would need
  `MAX_STREAMS`, which is #2.
- `RETIRE_CONNECTION_ID` parses and logs; acting on it needs an issued-CID
  pool (migration work), not #9's length validation.
- `ACK_ECN` is accepted in Initial and Handshake packets wherever `ACK` is
  (§12.4 Table 3), and app-level `CONNECTION_CLOSE` is no longer rejected in
  0-RTT, so a peer's close is honoured instead of converted into our own
  `PROTOCOL_VIOLATION`.
- `FRAME_ENCODING_ERROR` reporting names the frame that actually failed
  instead of hardcoding ACK.

Two spec corrections came out of reviewing §12.4 / §13.4 for this fix:

- Rust's §12.4 table is too strict. Table 3 lists `RETIRE_CONNECTION_ID` as
  `__01`, so it is legal in 0-RTT, but `rust/src/quic/packet.rs` groups it with
  the 1-RTT-only frames and its comment blames C for allowing it. C's
  permissive 0-RTT list is the correct one here.
- **Fixed separately as #37:** an unrecognized frame type must close with
  `FRAME_ENCODING_ERROR`, not the `PROTOCOL_VIOLATION` this parser error
  produced. Closing was always right — frames carry no length field, so nothing
  after an unknown one can be located — only the code was wrong.

0-RTT is out of scope permanently, which makes the §12.4 0-RTT list
unreachable: no early-data keys are ever derived, so those packets are skipped
at `quic_connection.c:1405-1408` before any frame is parsed. The remaining
Table 3 deviations (`HANDSHAKE_DONE` accepted in Handshake, and the unenforced
§19.14 `Maximum Streams > 2^60` check) are tolerance rather than breakage, and
tightening them would only add close paths.

ECN itself stays out of scope by choice and by construction. RFC 9000 §19.3
requires implementations to *handle* both ACK types, but the counts drive
congestion control only where ECN was enabled (§13.4.2.1), and the mandated
response to counts we never earned is to disable marking, never to close
(§13.4.2.2). Reporting is only required when the received ECN field is
accessible (§13.4.1), and it is not: the examples read with
`recvfrom(..., 0, ...)` and `YAWT_q_con_rx` takes no per-datagram codepoint.

Tests: `tests/test_frame_parse.c`, 11 cases when this landed and 13 now — #37
split the unknown-frame-type case into three. Coverage includes ACK_ECN range
underflow, ACK_ECN followed by PING in one packet, and the NEW_TOKEN empty /
overlong cases.

**How it was found.** Phase 1 review / corpus work, 2026-11-21.

**Rust port.** Yes, from the start of the wire codec.

#### 2. Streams are never reclaimed; MAX_STREAMS is never sent

**Symptom.** With the default `max_streams_bidi/uni = 16`, a long-lived
connection can stop opening streams after 16 of each type. On the receive
side a peer can create unbounded stream state (every lookup is also a linear
scan).

**Root cause.** `stream_userdata` entries are only destroyed when the whole
connection is freed. There is no enqueue of `MAX_STREAMS`.
`_stream_count_by_type` counts every stream ever opened and is used on the
send path; the receive path does not raise `STREAM_LIMIT_ERROR`.

**Fix.** Rust frees finished streams, sends `MAX_STREAMS`, and rejects
peer-opened streams past the limit. C takes the simpler path:

- Stream metadata is allocated lazily for locally initiated streams, on the
  first send or reset. `YAWT_q_con_next_stream_id()` only advances a counter;
  it does not allocate metadata or reserve a stream.
- `YAWT_q_con_send_stream()` allocates only the ID actually sent on. Lower IDs
  are not pre-created. A hardcoded send advances the ID counter past the ID it
  used, so `next_stream_id()` does not hand it out again.
- Receive enforces the advertised stream limit: a peer-initiated ID at or
  above `local_fc.max_streams_*` closes the connection with
  `STREAM_LIMIT_ERROR`. The check lives in the one RX open path, before any
  allocation.
- RFC 9000 §2.1: using a higher peer stream ID opens every lower ID of that
  type. The receiver materializes that whole range and advances
  `streams.peer_opened_*`, so the watermark is exact. A frame below the
  watermark with no entry names a stream that was opened, closed, and reaped;
  it is ignored rather than resurrected. Direction and frame-state policing
  (`STREAM_STATE_ERROR`) remains out of scope; the held check for locally
  initiated IDs can use `next_local_stream_id_*` as the same watermark.
- When every direction is terminal and no STREAM/RESET_STREAM frame is left
  in `tx_buffer`, `close_time` is set. That is the close point: `MAX_STREAMS`
  is granted for peer-initiated streams, the stream's final size moves into
  the connection's closed-stream credit meter (RFC 9000 §4.5), and
  `EVT_STREAM_CLOSE` fires so H3/WT/APP free their slots.
- The entry remains as a QUIC-only tombstone for the
  `stream_close_grace_ms` security-policy setting (default 10s), extended to
  at least two smoothed RTTs so a duplicate or retransmit from a slow peer
  still hits the ignore path. `_maint_retire_streams()` then frees it. Reaping
  is memory reclamation only: no protocol state changes, so advertised credit
  does not move when the entry disappears. A packet delayed beyond that window
  cannot resurrect a peer-initiated stream: its index is below
  `peer_opened_*`, so the missing entry is ignored. Locally initiated IDs stay
  lazy, where an absent ID below `next_local_stream_id_*` can still mean
  either skipped or reaped; that acceptance is unchanged.
- `RESET_STREAM` records the received Final Size, rejects a conflicting one
  with `FINAL_SIZE_ERROR`, and charges the gap above the received high-water to
  the connection hard meter (`stats.fc_rx_bytes`). The stream's
  `rx_highest_offset` becomes the final size, while `rx_next_offset` remains
  the delivered-byte cursor. Both stream and connection flow-control limits
  are enforced. Those are resource-accounting checks, not remote compliance.
- `RESET_RECEIVED` freezes only the RX half. Data after `STOP_SENDING` still
  counts toward flow control until a final size is known; after FIN/RESET the
  final size already covers every valid offset. `MAX_STREAM_DATA` and
  `STOP_SENDING` remain valid for the TX half of a bidirectional stream.
- `YAWT_q_con_reset_stream()` allocates metadata lazily like `send_stream()`,
  so `RESET_STREAM` can be the first frame that mentions a stream; a newly
  allocated stream sends final size 0.

Half-open caps are deferred to a later safety-guard phase. The stream limit
now bounds peer-created state; an implicit bidi stream's local send half can
still sit open until the app closes it or the peer sends `STOP_SENDING`.

**How it was found.** Design review §6.1 #5, 2026-11-20.

**Rust port.** Yes.

#### 3. Send-side flow-control stall

**Symptom.** If the app enqueues more than one window of data, no STREAM
frames for that stream (or, at the connection level, no STREAM frames at
all) go out until the peer happens to raise the limit.

**Root cause.** `_drain_tx` gates on total bytes **queued**
(`tx_next_offset` / `fc_tx_bytes`, named `tx_count_bytes` before the #4 split) rather than on each frame's end
offset. Frames that would fit inside the window are held back with the rest.

**Fix.** C now keeps `tx_next_offset` as the append position and adds
`tx_sent_offset` as the per-stream meter. `fc_tx_bytes` is the sum of those
sent high-waters and advances when the frame is copied into a packet. `_drain_tx` admits each
STREAM frame against its own `stream_end`, so frames inside the window go
immediately and only frames beyond a limit wait; retransmits have a zero
delta and are never flow-control-blocked. Whole frames still wait if they
straddle the remaining window. `test_fc_limits.c` adds honest stream- and
connection-limited over-window cases.

**How it was found.** Design review §6.1 #6; later confirmed in
`FLOW_CONTROL.md` §4.4.

**Rust port.** Yes.

#### 4. Flow-control and anti-amplification share counters

**Symptom.** `tx_count_bytes` / `rx_count_bytes` carried two different
quantities: wire bytes for anti-amplification before address validation,
stream body bytes for connection flow control after, zeroed at the
transition. The flow-control total therefore lost any stream bytes
counted before the seam, and handshake wire bytes polluted the
flow-control checks while still pre-validation.

**Root cause.** One field, two meters. `include/quic.h` documented the
phase switch as a choice, and it was one — but the choice was only
safe under an unstated precondition: no stream data before validation.
That held while 0-RTT was unimplemented, and it never held under
reordering — the 1-RTT read keys exist as soon as the server processes
the ClientHello, so an app-data packet overtaking the Client Finished
was counted (`quic_connection.c` STREAM handler) and then zeroed at
completion. RFC 9000 §19.9: "All data sent in STREAM frames counts
toward this limit ... This includes violations of remembered limits in
Early Data" — the fc meter spans the whole connection, the seam means
nothing to it. In the other direction §4 excludes CRYPTO bytes from
flow control entirely, so the pre-validation pollution was equally
wrong; with 0-RTT the same payload would have entered both meters,
inflating the 3× denominator at the §8.1 check. Design §6.1 #7;
`FLOW_CONTROL.md` §4.4.

**Fix.** `YAWT_Q_Stats_t` now carries single-purpose fields.
`fc_rx_bytes` / `fc_tx_bytes` count stream body bytes only (§4.5/§19.9:
largest-offset extension on receive, sent high-water on send — not
frame headers, not wire size), are written un-gated, and are never
reset; the zeroing in the completion block is deleted. Common-path
numbers are unchanged — post-validation the old code already metered
stream bytes — the difference is exactly the broken corners: pollution,
erasure, and the double-count. All enforcement, preemptive events,
`.consumed` reporting, and the send gates follow `fc_*`.

(This change originally also introduced a dedicated `amp_rx_bytes` /
`amp_tx_bytes` wire-meter pair for §8.1. Those are now removed — see #5 —
because mandatory Retry makes §8.1 a structural guarantee, so the meter
had no enforcement point.)

**Tests.** New `tests/test_fc_limits.c` counter case: `fc_rx_bytes` poked
before completion must survive EVT_CONNECTED (the deleted reset is what the
case regresses against); server `fc_rx` stays 0 across a CRYPTO-carrying
handshake; server `fc_tx` equals the exact sent payload; `fc_*` never
decreases.

**How it was found.** Design review §6.1 #7; reclassified from
"documented choice" to fix in the 2026-11-30 reordering analysis,
which also made it a stated precondition for any future 0-RTT work.

**Rust port.** Yes — this change adopts Rust's `amp_*`/`fc_*` split.

#### 5. Anti-amplification is disabled — closed, not applicable

**Symptom.** A YAWT server could send more than three times the bytes it has
received before the client's address is validated (RFC 9000 §8.1). The
`_drain_tx` check was explicitly log-only (`TEMPORARILY DISABLED`).

**Resolution.** This is now enforced **structurally**, so the byte-meter is
dead weight and has been **removed**. §8.1 bounds what a server may send to an
address it has not yet validated. In this tree that set is empty: a server
connection is created only from a packet carrying a valid Retry token
(`quic_connection.c`, the `RETRY_TOKEN_VALID` accept path), which stamps
`YAWT_Q_STATE_ADDR_VALIDATED` at birth. A first Initial with no (or a foreign)
token never creates a connection — the server replies with a single small
stateless Retry datagram and returns from the datagram. A token this process
minted that fails to open gets one stateless CONNECTION_CLOSE(INVALID_TOKEN)
Initial, not padded to 1200 (the close is not ack-eliciting), and the datagram
ends there. A server Initial in a datagram under 1200 bytes is discarded,
including when a leading `0x00` has moved the packet off offset 0; the client
is not closed. Those are the only pre-validation server outputs, each bounded
one-for-one by a received ≥1200-byte Initial that provoked it, so the 3× limit
holds by construction.
There is no `retry_policy` knob to disable Retry, so the old
`role == SERVER && !ADDR_VALIDATED` branch was unreachable.

The `amp_rx_bytes` / `amp_tx_bytes` meters, their `!ADDR_VALIDATED` gates, and
the log-only §8.1 stub are deleted. `YAWT_Q_STATE_ADDR_VALIDATED` itself is
kept (public enum, semantically correct, and the natural gate for the planned
migration / path-validation work); only its amp-specific reads went away — the
one remaining read is the validate-once guard on the Handshake path of the
receive code, so today it is effectively write-only observability.

**How it was found.** Design review §6.1 #8; reclassified as dead code when
mandatory Retry landed (`338c2a9`..`ab0ea24`), which post-dated the original
write-up.

**Rust port.** Rust turns the 3× limit on (Phase 2, t13s1) because it permits
servers to send before validation; this tree reaches the same safety property a
different way — by never accepting an unvalidated connection.

#### 6. ChaCha20 header protection is wrong

**Symptom.** If a peer negotiates `TLS_CHACHA20_POLY1305_SHA256` (common on
ARM clients without AES), header protection is computed with AES-128 and the
connection fails.

**Root cause.** `_hp_cipher_for_aead` in `src/crypt.c` maps AES-256-GCM to
AES-256-CBC and **everything else**, including ChaCha20, to AES-128-CBC.
GnuTLS `NORMAL` priority can still negotiate ChaCha20.

**Fix.** Rust Phase 3 (`aaa21a0`) uses ring for header protection and picks
AES or ChaCha20 from the negotiated suite. C now does the same through
`YAWT_q_crypto_hp_mask()`: AES-128/256-GCM and AES-128-CCM use AES-ECB (CBC
with a zero IV on one block), while ChaCha20-Poly1305 uses GnuTLS's raw
`GNUTLS_CIPHER_CHACHA20_32` with the 16-byte sample as its counter+nonce IV.
The RFC 9001 A.2 (AES) and A.5 (ChaCha20) vectors pass in
`tests/test_crypto_hp.c`.

**How it was found.** Design review §3.3 / §6.1 #9, 2026-11-20.

**Rust port.** Yes (via rustls + ring, not a GnuTLS patch).

#### 7. ACK-range underflow

**Symptom.** A malformed ACK with `first_ack_range > largest_ack` makes
`_pn_is_acked` compute `hi - first_ack_range` with wraparound, so the wrong
packet numbers can look acked.

**Root cause.** `src/quic_connection.c:79-81` has no underflow check.
RFC 9000 says this should be `FRAME_ENCODING_ERROR`.

**Fix.** C rejects a computed packet number below zero as
`YAWT_Q_ERR_FRAME_ENCODING_ERROR` in the parser and again before retiring
sent frames (`a1eed7d`). A range that lands on packet 0 stays valid.

**How it was found.** Design review §6.1 #13.

**Rust port.** Yes.

#### 8. NULL dereference on failed connection create

**Symptom.** If allocation fails while accepting a new connection, the
server can crash.

**Root cause.** In `YAWT_q_con_rx`, `con = YAWT_q_con_create(&info)` is
followed by `con->version = pkt.version` (and a `printf`) **before** any
NULL check (`src/quic_connection.c:1239-1242`). The client path
(`YAWT_q_con_connect`) does check.

**Fix.** C null-checks `YAWT_q_con_create` in `YAWT_q_con_rx` before use
(`8685bd6`).

**How it was found.** Design review §6.1 #13.

**Rust port.** Yes.

#### 9. Over-long CIDs are truncated

**Symptom.** A Connection ID longer than 20 bytes is silently shortened
instead of rejected.

**Root cause.** `YAWT_q_cid_set` in `include/quic_types.h:60` logged an error
and truncated to 20. Beyond corrupting the value, a lying `len` could make
the truncating `memcpy` read past a 20-byte `id[]` — the public entries
(`YAWT_q_con_create`, `YAWT_q_con_update_peer_cid`, `YAWT_q_crypto_init`)
accepted lengths up to 255.

**Fix.** `YAWT_q_cid_set` now returns `YAWT_Err_t` and rejects
`len > sizeof(id)` with `YAWT_Q_ERR_CID_TOO_LONG`, leaving `dst`
untouched — no truncation mode exists. The public entries guard their
inputs: `con_create` returns NULL before allocating,
`YAWT_q_con_update_peer_cid` propagates the error (its signature changed
`void` → `YAWT_Err_t`), and `crypto_init` fails with `CID_TOO_LONG`.
Wire ingress was already safe — the long-header parser rejects over-long
DCID/SCID length bytes (`quic.c:156/165`, pre-dates this change) — and
`NEW_CONNECTION_ID` parsing now distinguishes the illegal *value*
(`CID_TOO_LONG`, which closes `PROTOCOL_VIOLATION` per §19.19; safe
because the frame decrypted under Application keys, so the peer is
authenticated) from a truncated body (`SHORT_BUFFER`, packet dropped).
A pre-handshake Initial with an oversized DCID stays a silent discard
(§9), never a close. Transport-parameter CID binding is now validated too
(see #10).

**How it was found.** Design review §6.1 #13.

**Rust port.** Yes (stricter API).

#### 10. Transport-parameter validation is missing

**Symptom.** Peer transport parameters are not checked against the CIDs in
the packets (RFC 9000 §7.3). Duplicates and out-of-range values are also not
rejected, and a malformed length can silently truncate the extension.

**Root cause.** Design review §6.1 #12. The CID checks landed with the Retry
work (`338c2a9`), but the parameter walk still assigned values in place without
validating duplicates, value lengths, roles, or the §18.2 ranges.

**Fix.** `_tp_recv` is now a thin GnuTLS callback over
`YAWT_q_crypto_decode_transport_params()`. The decoder rejects malformed TLVs
(truncated headers, lengths past the extension, values with trailing bytes),
duplicate parameters, invalid ranges (`max_udp_payload_size < 1200`,
`ack_delay_exponent > 20`, `max_ack_delay >= 2^14`,
`active_connection_id_limit < 2`, stream limits above 2^60), server-only
parameters received by a server, malformed `preferred_address`, and the
existing §7.3 CID mismatches. It parses into a temporary
`YAWT_Q_FlowControl_t` and only publishes it on success.
`tests/test_transport_params.c` covers each branch. Rust added some encoding
checks later (`5b51fb2`, and the unwrap audit around `TransportParams::encode`);
the C decoder is now stricter on receipt.

**How it was found.** Design review.

**Rust port.** Partial; do not treat as a complete C fix.

#### 11. Window grows from `rx_highest`, not delivered data

**Symptom.** After a single lost packet at high speed, out-of-order data
pushes `rx_highest` up, the 75% auto-increase keeps doubling `MAX_DATA` /
`MAX_STREAM_DATA`, the sender never pauses, the 4 MiB reorder cap is hit in
tens of milliseconds, and the connection is closed with
`PROTOCOL_VIOLATION` — long before the 500 ms retransmit timer. The peer
did nothing wrong; it stayed inside the advertised credit.

**Root cause.** Both C and Rust (at the time) grew the window from
`rx_highest_offset` / `rx_highest`, and replied to BLOCKED by doubling the
peer-reported value, with no cap at “delivered + reorder buffer.” C's own
comment at the cap (`quic_connection.c` around the STREAM handler) assumes
“legitimate QUIC implementations deliver in-order,” which is false under
loss or reordering. C's cap is actually tighter than Rust's was, because it
counts slab slots, not payload bytes, so C dies even sooner in the same
scenario. `FLOW_CONTROL.md` §4 documents this as inherited from C, not
introduced by the port.

**Fix.** Rust commit `d138db0` grows credit from delivered `rx_next` and
caps advertised credit at the reorder buffer (16 MiB connection / 8 MiB
per-stream). C now does the same outcome without Rust's window state
machine: the existing double-in-place growth triggers on `rx_next_offset`
(connection: the sum of those) instead of `rx_highest`. The reorder cap
is absolute `ANB_slab_size` against `max_conn_rx_buffer_bytes` (a buffered
frame is a fixed slot; the cap does not grow with delivery). Advertised
credit is a separate ceiling, delivered + the credit cap (16 MiB
connection / 8 MiB per stream), including a BLOCKED reply. RESET/STOP still do not
release credit.
Uncommitted; `tests/test_fc_limits.c` drops the first data packet and checks
the limit stays put until the retransmission is delivered.

**How it was found.** Bulk-throughput tests on 2026-11-21 (t44s2), then
compared with C (t48s1). Written up in `rust/FLOW_CONTROL.md`.

**Rust port.** Yes (`d138db0`).

#### 12. Hard-limit check runs after auto-raise

**Symptom.** A peer that sends past an advertised limit had that limit doubled
first, then passed the hard check that was supposed to close it. Reproduced over
a real handshake: against a 2000-byte stream limit, a peer that writes through
offset 2568 got `auto-increased RX FC limit -> 4000`, no `CONNECTION_CLOSE`, all
2568 bytes delivered to the application, and one `EVT_FLOW_CONTROL` — plus a
MAX_STREAM_DATA telling it to keep going. Same story at the connection level
(`Connection: auto-increased RX FC limit -> 4000`). RFC 9000 §4.1 makes exceeding
the limit a `FLOW_CONTROL_ERROR`, and an endpoint that advertises a limit has to
be able to mean it: the whole point is that the receiver commits memory it may
not want to commit.

**Root cause.** In `src/quic_connection.c`'s STREAM handler,
`_preemptive_fc_stream_rx_limit_check` and `_preemptive_fc_conn_rx_limit_check`
were called from inside the credit-accounting block (which is where they could
double `fc.rx_max_data` / `local_fc.max_data` via `_fc_auto_adjust_*_rx`), and the
two §4.1 checks sat *below* it. So the values being compared were the ones the
violation had just produced.

**Fix** (`b820d75`). Counting first, then both §4.1 checks, then the threshold
path. The preemptive calls keep their original gate — they now run `if (grew)`,
so a duplicate or overlapping frame still cannot fire the event repeatedly — and
they run only if the frame was legal, which means a violating frame neither
closes-and-then-grows nor grows-and-then-passes. No new close path: §4.1 mandates
this one, and the code inside the two checks is unchanged.

Enforcing first is not the same as fully enforcing §4.1. A peer that *creeps* —
writes through 1284, then through 1600 — crosses the threshold in a legal frame,
so the doubling happens legitimately and its later overshoot is absorbed. That is
the auto-raise policy, not the check order: C grows the window from
`rx_highest_offset` (what the peer consumed) rather than from what the
application has actually delivered, which is #11. What this commit buys is that a
single frame cannot be forgiven by a limit written in the same breath.

Not copied from Rust: its 16 MiB / 8 MiB flow-control defaults. Untouched at
the time: the `rx_count_bytes` double duty as the anti-amplification counter,
which this change only moved lines around; that split became #4, since fixed.

**Tests.** `tests/test_fc_limits.c` — its own ctest
(`fc_flow_control_integration`), two processes over UDP loopback, real handshake,
real STREAM frames. Five cases: stream-level overshoot and connection-level
overshoot (both must close with `FLOW_CONTROL_ERROR`, leave both limits
untouched, and fire no courtesy event), then threshold-still-warns-and-grows,
exactly-at-the-limit-is-legal, and below-the-threshold-stays-quiet (the honest
path, which must not pay for the reorder). The overshoot cases were run and
confirmed failing before the reorder and passing after it. Why two processes is
written up in that file's header: a single process cannot route both ends,
because `YAWT_q_con_connect` indexes the client's own random DCID in the same
process-wide `_hash_odcid` the server lookup uses.

**How it was found.** C vs Rust comparison in `FLOW_CONTROL.md` §4.4 / t48s1.

**Rust port.** Rust had it right and said so: `on_stream` counts, hard-checks
`rx_highest > rx_max` and `fc_rx_used > local_max_data`, and only then grows —
`rust/src/quic/connection.rs:1880-1893`, whose comment names this C bug
explicitly ("C auto-raised the limit before this check, forgiving a peer that
broke the advertised one").

#### 13. BLOCKED events report the wrong side

**Symptom.** When the peer sends `DATA_BLOCKED` or `STREAM_DATA_BLOCKED`
(about *our receive* limit), the C event is tagged `YAWT_Q_FC_CONN_TX` /
`YAWT_Q_FC_STREAM_TX` with `tx_count_bytes` / `tx_next_offset`.

**Root cause.** Event-side mixup in the BLOCKED handlers
(`quic_connection.c` around 1106–1150). The `TX` tag was the original
API convention ("the peer's TX is blocked"), but the same tag is also
used by the preemptive send checks when *we* near the peer's limit, so
one tag carried two opposite meanings, and the payload reported our
send progress for an event about our receive window. Not an RFC 9000
violation; the wire handling (§4.1, §4.2, §19.12–19.13, including the
send-only-stream `STREAM_STATE_ERROR`) was already correct.

**Fix.** C now matches Rust's our-side convention (`d728f71`): a received BLOCKED
frame fires `YAWT_Q_FC_CONN_RX` / `YAWT_Q_FC_STREAM_RX` with
`current_limit` = our advertised limit and `consumed` = `fc_rx_bytes`
(then `rx_count_bytes`) / `rx_highest_offset`. Preemptive send-path checks stay `*_TX`. Header
docs in `quic_types.h` updated to the our-side convention. The
auto-adjust reply is untouched; basing the raise on the peer's reported
number instead of our delivered bytes stays with #11.

**How it was found.** `FLOW_CONTROL.md` §4.4 / t48s1.

**Rust port.** Yes.

#### 14. Retransmit give-up does not close the connection

**Symptom.** After `retransmit_max` retries, frames were left in the queue
and never sent again. A count-based close would also drop a late ACK.

**Root cause.** `_maint_retransmit` stopped at `retransmit_max` with a
`TODO: give up — close connection`.

**Fix.** C does not close. Backoff still grows from 0.5s × 1.5, then caps
at `retransmit_max_wait` (4s). Retransmits continue, so a late ACK can
recover the frame. A peer that stays silent is reaped by the idle timeout.
Rust closes after `retransmit_max`; that was not copied.

**How it was found.** Design review §6.1 #10; `FLOW_CONTROL.md` §4.4.

**Rust port.** Yes.

#### 37. Unknown frame types closed with the wrong error code

**Symptom.** A peer that sent a type outside the set RFC 9000 defines (plus the
DATAGRAM frames YAWT supports) — an extension frame, or a corrupted first byte
of a frame — got a `CONNECTION_CLOSE` carrying `PROTOCOL_VIOLATION` (0x01) with
Frame Type 0, where RFC 9000 §12.4 requires `FRAME_ENCODING_ERROR` (0x07) naming
the frame. The connection is terminated either way, so the damage is the number
itself: peers triage by error code, and a framing disagreement gets logged as a
protocol-state disagreement.

**Root cause.** `YAWT_q_parse_frame`'s `default:` set
`YAWT_Q_ERR_INVALID_PACKET` — an internal, non-wire code used for packet-header
faults — and `YAWT_q_con_rx` maps every frame error to `PROTOCOL_VIOLATION`
through `YAWT_q_con_close(con, err)`, which always reports Frame Type 0.

**Fix** (`298e214`). The `default:` now sets `YAWT_Q_ERR_FRAME_ENCODING_ERROR`. No new code
was needed downstream, because #1 had already built the path this reuses:
`_handle_frames` propagates the parse error, and for
`YAWT_Q_ERR_FRAME_ENCODING_ERROR` it closes directly with
`_send_connection_close(con, FRAME_ENCODING_ERROR, last_type)`. `last_type`
comes from `out->type`, which the parser fills in before the frame body can
fail, so the close names the offending numeric type as §19.19 asks. The generic
`YAWT_q_con_close(con, PROTOCOL_VIOLATION)` at the rx site then no-ops on
`_is_closing(con)`.

Two MUSTs, one line: §12.4 (unknown frame type → `FRAME_ENCODING_ERROR`) and
§19.19 (report the frame that triggered the error). §19.19's "0 when the frame
type is unknown" still applies where it belongs — if the type varint itself is
truncated, `out->type` stays 0 from the memset.

Closing rather than dropping stays correct: frames are not length-delimited, so
no frame after an unknown one can be located (§19.21). This is the reason #1's
"the connection closes" symptom description was accurate about the action and
wrong only about the number.

Not taken: §12.4 also permits (MAY) rejecting a frame type encoded longer than
necessary as `PROTOCOL_VIOLATION`. `YAWT_q_varint_decode` has no minimality
check, so a two-byte `0x3f` parses to the value 0x3f and lands here as an
ordinary unknown type. Tolerance costs nothing.

**Tests.** `tests/test_frame_parse.c`: unknown single-byte type asserts
`FRAME_ENCODING_ERROR` and `frame.type == 0x3f`; the overlong encoding of the
same type asserts the same pair; a lone `0x40` (truncated type varint) asserts
`SHORT_BUFFER` with `frame.type == 0`. The close itself is unreachable from a
unit test — `_handle_frames` and `_send_connection_close` are `static`, and the
tree has no include-a-.c pattern — so the code the peer actually receives is
covered by inspection, not assertion.

**How it was found.** Reviewing §12.4 and §13.4 while fixing #1, 2026-11-28.

**Rust port.** Rust got this right from the start: `Frame::parse` returns
`QuicError::UnknownFrameType(other)` for any type its codec does not know
(`rust/src/quic/frame.rs:374`), that variant maps to
`transport::FRAME_ENCODING_ERROR` (`rust/src/quic/error.rs:117-119`), and its
doc comment names C's `YAWT_Q_ERR_INVALID_PACKET` as the wrong answer
(`rust/src/quic/error.rs:31-33`). C was the deviating implementation.

#### 38. Multi-chunk stream writes emit offsets at twice their real position

**Symptom.** `YAWT_q_con_send_stream()` chunks anything larger than
`YAWT_Q_STREAM_CHUNK_MAX` (1284 bytes), and every chunk after the first carries
twice the offset it should. A 2568-byte write emits a frame at offset 0 and a
frame at offset 2568 rather than 1284; a 1600-byte write emits 1284 bytes at
offset 0 and the remaining 316 at offset 2568. The receiving side delivers the
first chunk and then buffers the rest as a gap that can never be filled, so an
application waiting for the whole write hangs. With FIN set the stream is
undeliverable forever; with a large enough write the buffered chunks also walk
into the §21.7 reorder cap and the connection dies with `PROTOCOL_VIOLATION`.
Nothing on the sending side reports a problem, and the byte count is right — only
the offsets are not.

**Root cause.** The send loop in `src/quic_connection.c` passes
`SUD_META(sud)->tx_next_offset` as the encoder's `initial_stream_offset` on every
iteration, while `YAWT_q_encode_frame_stream()` computes
`stream_offset = initial_stream_offset + iov_offset`. Its documented contract is
"the stream offset corresponding to `iov[0]` byte 0" (`include/quic.h:166`), i.e.
the base of the whole write. `tx_next_offset` has already absorbed the previous
chunks, so `iov_offset` is added to a base that already contains it: chunk *k*
lands at `2 · k · 1284` instead of `k · 1284`.

**Fix.** Fixed in C (`31c0b99`): hoist the base above the loop and pass that.
`tx_next_offset` still advances per queued chunk as the append position. After
the #3 fix, the TX flow-control gates read `stream_end`/`tx_sent_offset`, and
`reset_stream`'s final size reads `tx_sent_offset` (the highest offset actually
sent), not the append position.

**How it was found.** Writing `tests/test_fc_limits.c` for #12. That harness
needed a 2568-byte stream to cross the flow-control limit mid-write, and the
receiver reported `consumed 2884` for a 1600-byte send. The test now writes one
chunk per `YAWT_q_con_send_stream()` call so that it measures the §4.1 check
order instead of this.

**Rust port.** Rust is correct. `send_stream` hoists the base before advancing the
counter — `let start = s.tx_next; ... s.tx_next += total;`
(`rust/src/quic/connection.rs:2435-2441`) — then walks a local `offset` across
`data.chunks(STREAM_CHUNK_MAX)`, so chunk *k* gets `start + k · chunk` as it must.
C now does the same (`31c0b99`).

#### 39. Client's own odcid index shadows the server connection in one process

**Symptom.** A process hosting both a client (`YAWT_q_con_connect`) and a
server (`YAWT_q_con_rx`) could never complete a loopback handshake: the
client's Initial was routed back to the client itself, which then tried to
decrypt its own packet (gnutls -24). This forced `tests/test_fc_limits.c`
into a two-process fork harness (`5b3e6b1`), whose commit message documents
the constraint.

**Root cause.** `YAWT_q_con_create` indexes *every* connection — including
clients — in the process-wide `_hash_odcid` under its original DCID. The
client's original DCID is the random value it just invented for the server,
and the server connection created from that Initial is indexed under the
same bytes. `find_by_cid`'s `HASH_FIND` returns the first-added match — the
client — so the server connection is never found. Even a lookup miss would
not help: the server's `HASH_ADD` would create a duplicate key that still
resolves to the first-added entry.

**Fix.** Generation-namespaced composite keys. `YAWT_Q_CidKey_t`
(`include/impl/quic_types.h`) nests `YAWT_Q_Cid_t` under a `uint64_t
generation`; `Context.cid` and `.original_dcid` become that type. Every
endpoint mints a generation from a monotonic counter: `con_connect` for
clients, and a new `YAWT_q_con_listen()` for server anchors. A listener is a
lightweight `Context` (`is_listener`) carrying only the namespace — no peer,
crypto, slabs, or hash registration, so `con_maintain` never sees or reaps it
and it emits no events. `con_rx` and `find_by_cid` take a **required** trailing
`const YAWT_Q_Context_t *parent` (the client's own con, or the server's
listener) and scope the lookup to `parent->cid.generation`; `con_rx` stamps the
namespace into the server child's `Con_Create_Info_t.generation`. NULL parent
is a logged error, not a default — an earlier draft reserved generation 0 as a
shared server namespace, but that left two servers in one process sharing one
odcid keyspace, so a client-chosen DCID reused toward the second server would
route to the first server's connection. Key bytes are generation + id prefix
(`keylen = 8 + cid.len`; the trailing len byte stays outside the hash, as
before). No role gate: the client's odcid entry remains indexed but can no
longer collide with the server's. The generation is deliberately a counter, not
a CID, so it stays fixed across future CID rotation (RFC 9000 §5.1.1); on
rotation the cid key must be re-hashed. `con_maintain`'s `HASH_ITER` is
key-agnostic and unchanged — every context still gets maintenance regardless of
namespace. `con_free` early-returns for listeners (a never-registered item must
not reach `HASH_DELETE`).

**How it was found.** Writing the #12 harness: same-process loopback failed
with gnutls -24, traced to the shared odcid key.

**Regression.** `tests/test_fc_limits.c` is now single-process (the fork,
log redirection, and exit-code protocol are gone) and adds two isolation cases:
"two clients, one server, one process" (two client generations against one
server namespace) and "two servers, one process" (two listeners with distinct
generations). Both handshakes complete and both deliveries arrive complete and
correctly addressed in each.

**Follow-up (uncommitted).** Once mandatory Retry landed, neither clients nor
servers needed `_hash_odcid` (a server connection is only created from a
retried Initial addressed to our advertised 20-byte SCID, never from the
client's random original DCID). The generation-namespaced `YAWT_Q_CidKey_t`,
`_hash_odcid`, `YAWT_q_con_listen()`, `is_listener`, and the `parent` parameter
have been removed. `_hash_cid` is keyed solely on each connection's locally
minted 20-byte `con->cid`, `con->original_dcid` stays a plain field for Retry
and TP checks, and `YAWT_q_con_rx` / `YAWT_q_con_connect` take a lightweight
user-owned `YAWT_Q_Endpoint_t { role, cred, user_data }` with cross-role
dispatch blocked (`con->role != ep->role`) and `P_EVT_TX.endpoint_user_data`
routing stateless replies on multi-socket servers. Both single-process
coexistence cases in `tests/test_fc_limits.c` continue to pass under this model.

#### 40. Zero-length server SCID hard-fails the client

**Symptom.** A server whose first Initial chose a zero-length Source Connection
ID — legal per §5.1, and §7.3 requires the `initial_source_connection_id` TP
(0x0f) with a zero-length value — made the client close the connection with
TRANSPORT_PARAMETER_ERROR. The §7.2 adoption block gated on
`pkt.src_cid.len > 0`, so `have_peer_initial_scid` was never set, and the
fail-closed TP check ("no observed first-Initial SCID, cannot validate 0x0f")
fired against a correct peer. Introduced by `ab0ea24` together with the
fail-closed check; the pre-existing conjunctive comparison passed silently.

**Fix.** Record the peer's first Initial SCID regardless of length, and adopt
it as `peer_cid` even when the length is 0 (§7.2). `YAWT_q_con_update_peer_cid`
still rejects an empty CID; that is a later-update API, not handshake adoption.
Outgoing long-header and 1-RTT encoding already write zero DCID bytes. The TP
comparison then matches a zero-length 0x0f, and a later Initial with a different
SCID is discarded per §7.2 without closing.

**Tests.** `test_client_records_zero_length_server_initial_scid`: the
zero-length server Initial is adopted (`peer_cid.len == 0`), and a subsequent
Initial carrying a different SCID is discarded rather than adopted or closed.

**How it was found.** Review of `ab0ea24`..`6b865d9` against RFC 9000 §5.1 /
§7.3 / §18.2.

#### 41. Retry-after-Initial and changed-SCID-Initial discard rules unenforced

**Symptom.** Two §7.2 / §17.2.5.2 discard rules had no enforcement point.
(a) A client that had already processed a server Initial would still accept an
injected Retry — `_handle_client_retry` checked only "have I spent my one
Retry" — letting an on-path attacker redirect the Destination Connection ID
mid-handshake. (b) A server did not discard subsequent Initials carrying a
different Source Connection ID; only the client side had the rule.

**Fix.** (a) `_handle_client_retry` also discards when the peer's first
Initial SCID is recorded — a marker set only when that Initial is unprotected
and processed, exposed as `YAWT_q_crypto_peer_initial_scid_seen()`. (b) The
SCID is cleartext, so once it is recorded the differs-check runs before
unprotect, on both sides. It discards; it does not close. The first SCID is
not recorded at connection creation: a token-valid Initial whose AEAD fails
leaves `peer_cid` empty, and the retransmission that does unprotect is the
one that pins it.

**Tests.** `test_client_discards_retry_after_server_initial` (a well-formed
Retry with valid integrity is discarded once a server Initial was processed);
`test_server_discards_initial_with_changed_scid`, with a same-SCID control
whose CONNECTION_CLOSE is processed — proving the discard is the §7.2 rule and
not a decrypt failure.

**How it was found.** Review of `ab0ea24`..`6b865d9` against RFC 9000 §7.2 and
§17.2.5.2.

#### 42. Short Retry SCID rejected on client; short client Initial DCID accepted on server

**Symptom.** Two complementary RFC 9000 §7.2 / §17.2.5 CID-length bugs. (a) A
server that sends a Retry with a Source Connection ID shorter than 8 bytes
(including 0 bytes, legal per §17.2.5 and RFC 9001 §5.2) caused the client to
fail Initial key re-derivation after accepting the Retry. (b) Conversely, a
server receiving a client's first Initial with a Destination Connection ID
shorter than 8 bytes (illegal per §7.2) would still mint and send a Retry token
wrapping that illegal `odcid`, and `YAWT_q_crypto_retry_token_open` did not
reject `odcid.len < 8`.

**Root cause.** `YAWT_q_crypto_derive_initial_keys()` in `src/crypt.c` enforced
`dcid->len < 8` unconditionally, conflating the §7.2 client first-Initial DCID
minimum with general Initial key derivation (which must accept any 0–20 byte
server-chosen Retry SCID). Meanwhile, server Retry ingress in `YAWT_q_con_rx`
and `YAWT_q_crypto_retry_token_open` had no `< 8` check on the client's first
Initial DCID.

**Fix.** `YAWT_q_crypto_derive_initial_keys()` now accepts any legal CID length
`0..20`. Server Retry ingress discards a tokenless/foreign-token Initial when
`pkt.dest_cid.len < 8`, and `YAWT_q_crypto_retry_token_open()` rejects any
token with `tok.odcid.len < 8` as `YAWT_Q_RETRY_TOKEN_INVALID`. In the same
Retry-handling pass, `_handle_client_retry` now allocates the token buffer and
derives the new Initial keys before mutating `peer_cid` / `retry_token` /
`used_retry`, and `_drain_tx` deducts the Retry token and its varint overhead
from the Initial packet payload budget so encoded packets stay within
`YAWT_Q_MAX_PKT_SIZE`.

**Tests.** `test_client_accepts_short_retry_scid` (0-byte Retry SCID accepted
and Initial resent) and `test_server_rejects_short_client_odcid` (4-byte DCID
discarded with no Retry; sealed token with 4-byte `odcid` rejected on open) in
`tests/test_retry.c`.

**How it was found.** Review of Retry ingress and key derivation against RFC
9000 §7.2 / §17.2.5 and RFC 9001 §5.2.

#### 43. Client `YAWT_q_con_rx` entered server Retry/accept path and allowed unbound `peer_addr`

**Symptom.** `YAWT_q_con_rx` did not distinguish client and server endpoints
when handling Initial packets: (a) a client socket receiving an Initial with an
unknown DCID entered the server Retry / `INVALID_TOKEN` / accept branch and
could emit server Retry packets or spawn server connections; (b) clients also
applied the server-only §14.1 `< 1200`-byte Initial discard rule; and (c)
passing a NULL or empty `peer_addr` was tolerated instead of rejected, which
would seal a Retry token bound to an empty address (§8.1.4).

**Root cause.** `YAWT_q_con_rx` only took `parent` for namespace scoping and
checked `!con && pkt.type == YAWT_Q_PKT_TYPE_INITIAL` without checking endpoint
role, and fell back to `addr = NULL, addr_len = 0` when `peer_addr` was absent.

**Fix.** Replaced `parent`/`YAWT_q_con_listen()` with a required
`const YAWT_Q_Endpoint_t *ep` carrying `{ role, cred, user_data }`, and made
`YAWT_q_con_rx` return `YAWT_Err_t`. `con_rx` now validates `ep` (client or
server role), non-empty `peer_addr`, and non-NULL `data` (returning
`YAWT_Q_ERR_INVALID_PARAM`), guards against cross-role connection dispatch
(`con->role != ep->role`), restricts both the `< 1200`-byte Initial discard and
the Retry/accept path to `ep->role == YAWT_Q_ROLE_SERVER`, and passes
`con = NULL` with `ep->user_data` in `P_EVT_TX.endpoint_user_data` for
stateless Retry / `INVALID_TOKEN` replies. `YAWT_q_con_connect` likewise takes
`const YAWT_Q_Endpoint_t *ep` (requiring `YAWT_Q_ROLE_CLIENT`) and returns
`YAWT_Err_t`.

**Tests.** `test_client_ignores_unknown_dcid_initial` and
`test_con_rx_rejects_missing_endpoint_and_peer` in `tests/test_retry.c`.

**How it was found.** Review of `YAWT_q_con_rx` server/client dispatch paths
and endpoint lifecycle refactor.

#### 44. Zombie server connections from inert retried Initials never timed out

**Symptom.** If a peer sent a valid Retry token in a retried Initial whose
ciphertext failed AEAD (or never sent another valid packet), the server created
a `YAWT_Q_Context_t` that stayed in `_hash_cid` forever and was never reaped by
`YAWT_q_con_maintain()`. Separately, `_maint_ping` could enqueue keepalive
PINGs before the handshake completed or before any packet had been sent.

**Root cause.** `YAWT_q_con_create()` left `con->stats.last_rx` at `0`, and
`_maint_kill()` skips idle-timeout checks whenever `last_rx == 0` (waiting for
the first successfully unprotected packet to populate it). If that first packet
never unprotected, the idle timer was never armed.

**Fix.** `YAWT_q_con_create()` now takes `double now` and initializes
`con->stats.last_rx = now` at connection birth so idle timeout always runs.
`_maint_ping()` now requires both `con->stats.last_tx != 0` and
`YAWT_q_crypto_is_handshake_complete(con->crypto)` before emitting keepalive
PINGs.

**Tests.** `test_server_zombie_after_inert_retried_initial_times_out` in
`tests/test_retry.c`.

**How it was found.** Review of server connection creation on the `RETRY_TOKEN_VALID`
path after deferring SCID recording until AEAD success (#41).

### HTTP/3

#### 15. C `h3_client` vs rfc-editor: mid-download PROTOCOL_VIOLATION

**Symptom.** In June 2026, `./install/bin/examples/h3_client` fetching
`https://www.rfc-editor.org/rfc/rfc9114.txt` was closed by the peer with
QUIC `CONNECTION_CLOSE` error 0x0a (`PROTOCOL_VIOLATION`) after a partial
body. Logs showed `QPACK decode failed` (`DYNAMIC_TABLE_UNSUPPORTED` or
`MALFORMED`), no `EVT_HEADERS`, and H3 framing that treated body bytes as
frame types.

**Root cause.** `grok_findings.md` (2026-06-26) ranked several causes: H3
frame reassembly / cursor desync on bidi stream 0; QPACK capacity advertised
as 0 while some servers still emit dynamic references; silent decode
failure with no RESET or H3 error; possible QUIC ACK / flow-control
contributors. This was a diagnosis, not a single proven line.

**Fix.** In the following two weeks the C tree got QPACK encode fixes
(`40af3bf`), H3 buffering rework (`c55f412`, `82363bf`, `7723b5d`),
header-only uni-stream handling (`0d92e08`), lowercase field names
(`b16eb2e`), and the stream-ID allocator (`09bfee3`). **Whether a current
C `h3_client` completes the rfc-editor fetch is unverified** — it was not
re-run for this write-up. On 2026-11-25 the Rust client downloaded the
full 155,206-byte rfc9114.txt with status 200 and no
`PROTOCOL_VIOLATION` (t61s2; test in `rust/tests/h3_rfc_editor.rs`,
commit `039ef7c`).

**How it was found.** Live `h3_client` run; written up in `grok_findings.md`.

**Rust port.** The Rust client does not reproduce the failure. That does
not by itself prove the C client is fixed.

**Verification (2026-11-30).** Re-run live against the current C tree
(`d031d72`): three consecutive `h3_client` fetches of
`https://www.rfc-editor.org/rfc/rfc9114.txt` — HTTP `:status` 200, the full
155,206-byte body reassembled (stream totals identical across runs; the
644-byte surplus over the file size is H3 HEADERS/DATA framing counted in
the stream offset), `fin` delivered, exit 0. Zero `PROTOCOL_VIOLATION`
occurrences; the peer never sent a CONNECTION_CLOSE. The June failure did
not reproduce; #31–#36 resolved it. Item closed.

### TLS

See #6, and the earlier C handshake fixes in section B (#21, #26–#28).

---

## B. Earlier C fixes from git (March–July 2026)

These are C-code bug fixes with a clear commit message and a matching diff.
Author on these commits is Dylan. Descriptions below are from the diffs,
not from a re-run of the old failures. Commit dates are America/New_York
(the commits themselves use UTC-4 in this period).

### QUIC

#### 16. Packet number 0 discarded; reordered PNs dropped (RFC 9000 §12.3)

**Symptom.** The first packet in a space (PN 0) could be treated as already
seen. Independently, a high-water-only “largest PN” check discarded any
packet below the highest seen, so a reordered packet was dropped and had to
be resent.

**Root cause / fix.** `eb73b0c` (2026-06-18) added the §12.3 discard rule
against a high-water mark. `4de14ff` the same day renamed the counters to
`next_pkt_num_*` and compared `full_pn < next`, so PN 0 is accepted
(`largest_pn = next - 1` for reconstruction). `e30c5aa` (2026-07-05) added
a 128-PN sliding bitmap so a reordered PN inside the window is accepted
once, while duplicates and PNs below the window are dropped.

**How it was found.** RFC 9000 §12.3 review; later a performance /
duplicate-check change. There is also an untracked plan at
`.opencode/plans/fix-pn0-duplicate-discard.md`.

**Rust port.** Rust has `PnWindow` and Appendix A reconstruction from Phase 1.

#### 17. PING forbidden in Initial and Handshake

**Symptom.** A PING in an Initial or Handshake packet would be treated as
not allowed, even though RFC 9000 permits it (and a probe PING is useful
when a client is blocked on anti-amplification).

**Root cause / fix.** `ba50161` (2026-06-19) added `YAWT_Q_FRAME_PING` to
the allowed-frame lists for Initial and Handshake in
`_frame_allowed_in_packet`.

**How it was found.** Git; message is only “bugfix”. The diff is unambiguous.

**Rust port.** Yes (PING is allowed in those packet types).

#### 18. Flow-control initial-limit mixup

**Symptom.** Newly opened streams could get the wrong `rx_max_data` /
`tx_max` (local vs remote, bidi vs uni).

**Root cause / fix.** `0f43c7e` (2026-06-20) added hard RFC 9000 §4.1
enforcement and transport error codes. `852a4dd` (2026-06-23) set initial
limits from stream type and role, with a comment citing RFC 9000 §18.2
(`bidi_local` vs `bidi_remote`).

**How it was found.** Git (“flow control mixup fix”, “fixed flow control”).

**Rust port.** Rust uses the same local/remote, bidi/uni mapping.

#### 19. Retransmits counted again for flow-control credit

**Symptom.** If a STREAM frame was retransmitted or overlapped, receive
or send counters could move as if new bytes had been sent.

**Root cause / fix.** `71572dc` (2026-07-05) and `b78690e` (2026-07-06)
switched metering to highest offset so each offset is counted once, matching
RFC 9000 §4.1 / §4.5. Commit message: “FC is based off offset maxes not
redelivery of bytes if an ACK is missed.” RX uses `rx_highest_offset`; TX now
uses `tx_sent_offset` (`tx_next_offset` is only the append position since the
#3 fix above).

This is the *correct* RFC metering. It is separate from bug #11, which is
about growing the *advertised window* from that highest offset instead of
from delivered data.

**How it was found.** Git / RFC work.

**Rust port.** Rust meters the same way (and later fixed #11 on top).

#### 20. Overlapping STREAM frames not trimmed

**Symptom.** A retransmit that is cut at different offsets can straddle
`rx_next_offset`. Without trimming, the already-delivered prefix could be
delivered again or the in-order fast path would miss the new suffix.

**Root cause / fix.** `120ded4` (2026-07-05, “handle reordering of stream
offsets, they can be repackaged with overlap”). Receive and
`_drain_stream_rx` now skip a fully delivered range and trim a straddle
so delivery starts at `rx_next_offset`.

Out-of-order overlapping chunks can still occupy more than one slab slot
until they drain (C counts slots, not unique payload bytes). That is a
tighter cap, not the Rust “count unique buffered bytes once” fix in
`f938992`.

**How it was found.** Git.

**Rust port.** Delivery trimming was ported; unique-byte insertion in the
reorder map was added later (`f938992`) after a Rust-only accounting gap
was found. YAWT itself does not repacketize at different offsets.

#### 21. Out-of-order CRYPTO frames

**Symptom.** Handshake bytes that arrived in the wrong order were not
reassembled, so the TLS handshake could fail. A later drain that only walked
the FIFO once could still miss a fragment that had just become contiguous
earlier in the queue.

**Root cause / fix.** `43dbfa4` (2026-07-01) started buffering CRYPTO frames
for out-of-order processing. `2ff7039` (2026-07-03) re-scans the buffer until
a pass makes no progress, and silently ignores CRYPTO at a level whose keys
are already retired (RFC 9000 §12.4).

**How it was found.** Git (“crypto fix for out of order frames”).

**Rust port.** Rust reassembles CRYPTO frames as well.

#### 22. AEAD nonce used the truncated packet number

**Symptom.** Header protection has to be removed before the full PN is
known. If decryption uses the truncated on-wire PN in the nonce, AEAD fails
or (worse) is computed wrongly.

**Root cause / fix.** `54cebde` (2026-07-05, “fix pn”). After unmasking, the
code re-reads the PN length, reconstructs the full packet number (RFC 9000
Appendix A), and only then builds the AEAD nonce.

**How it was found.** Git.

**Rust port.** Yes; RFC 9001 Appendix A test vectors are part of Phase 3.

#### 23. Handshake frames retransmitted after keys are dropped

**Symptom.** After the handshake completes, Handshake keys are discarded
(RFC 9001 §4.9.2). Unacked Handshake frames can never be acknowledged, so
they would retransmit until the retry cap.

**Root cause / fix.** `852a4dd` (2026-06-23) also purges Handshake-level
frames once the address is validated / the handshake is done.

**How it was found.** Same “flow control mixup” commit; the CRYPTO/Handshake
purge is in that diff.

**Rust port.** Rust drops Handshake frames after the keys are discarded.

#### 24. Header-only uni-stream encode failed

**Symptom.** Opening an H3 uni stream that is only the stream-type varint
(no payload yet) could fail inside `encode_frame_stream`.

**Root cause / fix.** `0d92e08` (2026-06-26, “encode_frame_stream and
header-only uniframe bugfix”). After the stream-type prefix is consumed, a
zero-length remaining chunk is now treated as success.

**How it was found.** Git.

**Rust port.** Uni-stream opens in Rust allow a type-only first write.

#### 25. ACK claimed every packet from 0 through largest

**Symptom.** With `range_count = 0` and `first_ack_range = largest_ack`, an
ACK says “I have received every PN from 0 through largest.” If anything in
that range was lost, the sender will never retransmit it.

**Root cause / fix.** `0f42968` (2026-06-26, “fix ack handling, better debug
logging”) sets `first_ack_range = 0`, so the ACK covers only `largest_ack`.
The stack still does not send multi-range ACKs. That is a known limit, but
it no longer over-acks holes.

**How it was found.** Git; also discussed in `grok_findings.md` the same day
(that note may describe the pre-fix behavior).

**Rust port.** Early Rust also sent simple single-PN ACKs; richer ranges
were left out on purpose to match C.

#### 29. Initial padding / length

**Symptom.** Some peers set the Initial length shorter than YAWT expected,
or PADDING was not treated as a normal frame, so parsing or TX packing
failed.

**Root cause / fix.** `d0761f3` (2026-06-22, “padding handling”). Comments in
the diff note that some implementations set Initial length shorter, and that
PADDING belongs in packets.

**How it was found.** Git / interop.

**Rust port.** Rust parses and emits PADDING.

#### 30. Final size, 64-bit packet numbers, PN exhaustion

**Symptom.** FIN / `RESET_STREAM` final-size was not checked (RFC 9000
§4.5). Packet numbers were not consistently 64-bit. Sending a PN of 2^62−1
must close the connection without another packet (RFC 9000 §12.3).

**Root cause / fix.** `2d91166` (2026-06-20, “fin checking, pn upgrade to
64 bit”) added `rx_final_size`, final-size checks on STREAM (a RESET
validation TODO was left in a comment), 64-bit PNs, and a close when the
send PN would overflow. That overflow close is still in C
(`quic_connection.c:1465`).

**How it was found.** Git / RFC work.

**Rust port.** Yes.

### HTTP/3 and QPACK

#### 31. QPACK encode bit packing

**Symptom.** Encoded field lines could be malformed (wrong prefix-integer
packing or static-table bits), so a peer would fail QPACK decode.

**Root cause / fix.** `40af3bf` (2026-07-02, “qpack fix”) reworked
`src/qpack.c` encode paths (indexed lines, literal with name reference,
literal name) and how `encode_prefix_int` fills the prefix bits.

**How it was found.** Git; likely related to the rfc-editor / QPACK work
around the same time (#15).

**Rust port.** Rust has its own static-only QPACK encoder/decoder with
tests and an `h3_codecs` fuzz target.

#### 32. Header field names not lowercased

**Symptom.** Mixed-case field names on the wire violate RFC 9114 §4.1.2 /
§4.2 and can be rejected.

**Root cause / fix.** `b16eb2e` (2026-07-02, “fixes from opus”) — a
two-line change in `src/h3.c` to lowercase field names. “Opus” here is the
review source named in the commit message.

**How it was found.** Review, then that commit.

**Rust port.** Rust lowercases (or only emits lowercase) header names.

#### 33. H3 stream IDs vs `next_stream_id`

**Symptom.** H3 opened the control and QPACK uni streams with hardcoded IDs
(client 2/6/10, server 3/7/11), while `YAWT_q_con_next_stream_id` scanned
live metadata. The two could get out of step; `h3_client` also used
`stream_id = 0` for the request instead of the allocator.

**Root cause / fix.** `09bfee3` (2026-07-08, “bugfixes”) added monotonic
`next_local_stream_id_bidi/uni` counters, advanced them from
`_stream_meta_add` as well as `next_stream_id`, and switched
`YAWT_h3_send_settings`, `YAWT_h3_open_qpack_streams`, and `h3_client` to
the allocator.

**How it was found.** Git (“bugfixes”).

**Rust port.** Rust allocates local stream IDs from counters and creates
skipped lower IDs (RFC 9000 §2.1).

#### 34. H3 payload-blob reuse

**Symptom.** Reusing a payload blob across H3 frames led to incorrect
buffering (stale or already-consumed data). The commit is a revert, which
is the evidence that the reuse was wrong.

**Root cause / fix.** `7723b5d` (2026-07-05) reverts “reusing payload blob
for h3 streams.” `c55f412` and `82363bf` the same day adjust H3 frame
buffering (reset / destroy the payload after dispatch, keep a header
scratch buffer).

**How it was found.** Git. Exact crash-or-desync symptom is not spelled out
beyond the revert; treat details of the failure mode as slightly thin, but
the revert itself is a real fix.

**Rust port.** Rust H3 parsing does not share a recycled payload blob this
way.

### WebTransport

#### 35. WT signal was a raw byte, not a varint

**Symptom.** The WebTransport session / stream signal on the HTTP/3 stream
was written or read as a single raw byte. Peers that encode it as a varint
(as the draft requires) would not interoperate.

**Root cause / fix.** `d33c501` (2026-07-02, “wt signal is a varint, not a
raw byte”) in `src/h3.c`.

**How it was found.** Git / draft review.

**Rust port.** Rust treats the signal as a varint.

#### 36. CLOSE_SESSION error code parsed as a varint

**Symptom.** A `CLOSE_SESSION` capsule from a peer would be parsed wrongly:
the application error code and the message would be misaligned.

**Root cause / fix.** `09bfee3` (2026-07-08) in `YAWT_wt_parse_capsule`:
draft-ietf-webtrans-http3-15 §6 says the application error code is a
fixed 32-bit big-endian integer, not a varint.

**How it was found.** Git (same “bugfixes” commit as #33).

**Rust port.** Rust should be checked against the same draft text; the
intent of the C fix was carried into the port, but this write-up did not
re-verify the Rust capsule parser line-by-line.

### TLS

#### 26. TLS 1.3 middlebox compatibility mode left on

**Symptom.** GnuTLS may send a non-empty `legacy_session_id` /
ChangeCipherSpec, which RFC 9001 §8.4 prohibits for QUIC, and a strict peer
will abort the handshake.

**Root cause / fix.** `6eb00ce` (2026-06-22) sets
`%DISABLE_TLS13_COMPAT_MODE` so GnuTLS sends an empty `legacy_session_id`.

**How it was found.** Git (“tls handshake bugfixing”).

**Rust port.** rustls's QUIC API does not use middlebox compatibility mode.

#### 27. Transport-parameter direction

**Symptom.** Parameters such as `disable_active_migration` (0x0c, server-only
in RFC 9000 §18.2) could be sent or expected in the wrong handshake message
(ClientHello vs EncryptedExtensions) depending on role.

**Root cause / fix.** `caac716` (2026-06-22), also “tls handshake bugfixing.”

**How it was found.** Git.

**Rust port.** Rust carries transport parameters through rustls's QUIC TP
hook with role-appropriate encode/decode.

#### 28. GnuTLS client handshake / TP encoding

**Symptom.** Client handshake work exposed a GnuTLS / transport-parameter
encoding problem (IDs and lengths need to be varints).

**Root cause / fix.** `2d81deb` (2026-06-21, “gnutls handshake issue
discovered with client work”) in `src/crypt.c` and `src/quic.c`. The diff
encodes transport-parameter ID and length as varints and includes
`max_udp_payload_size` and `active_connection_id_limit`. Fine-grained
“what exactly failed on the wire” is only as specific as the commit
message.

**How it was found.** Client bring-up, then that commit.

**Rust port.** Rust encodes TPs with varints.

---

## C. Ambiguous, reported-only, or not included

- **Two “unpack” bugs.** On 2026-11-25 Dylan asked for the call sites of
  two critical “unpack” bugs in YAWT. Nothing in the repo, commit messages,
  notes, or this conversation named them. They are still an open question
  on `~/yawt-worklist.md`. **Unverified; not listed in the table.**

- **CID truncation (#9) and TP validation (#10)** were reported in the
  design review. Both are fixed in C (see their entries): the CID API
  rejects over-long values, and the transport-parameter decoder validates
  CID binding, duplicates, and §18.2 ranges.

- **`445dfce` (“bug fixes, fuzzers”, 2026-07-03)** mainly adds fuzz
  targets and a few small source guards. The exact bugs, if any, are not
  described. Not listed as a numbered fix.

- **`ae1227c` (“fixes”, 2026-06-25)** turns WebTransport settings off by
  default so standard HTTP/3 servers are not sent WT TPs. That is a
  compatibility precaution, not clearly a defect fix.

- **`e30c5aa` (“udp performance - pn windowing dupe check”, 2026-07-05)** wired
  `tests/test_pn_window.c` into `tests/CMakeLists.txt` and `test_main.c` but
  never added the file itself, so a fresh clone could not build `yawt_tests`
  until 2026-11-28. Repo hygiene, not a runtime bug: the eight cases exist only
  as untracked files, and all eight pass against the current window code.

- **Layering leaks** in the design review (ALPN hard-coded to `"h3"`,
  `security.h` holding H3/WT policy, `con_free` knowing about H3/WT slots,
  GnuTLS types leaking through headers) are design issues, not runtime
  bugs, and are omitted from the table.

- **CRYPTO TX offsets restarting at 0** on each `_push_crypto_frames` call
  was flagged as wrong for rustls but “fine with GnuTLS's batching today”
  (design §6.1 #13). Not treated as a current C runtime bug.

- **`printf` in library RX-accept path** (`quic_connection.c:1241`) is
  still there; it is messy and sits next to bug #8, but it is not a
  separate functional bug.

- **Rust fuzz bugs** `8768142` and `6c9f02d` are Rust-only, as noted under
  the table.

---

## What this suggests, if you want a next step

Remaining open item: none of the original C bugs. **#2** (stream state /
`MAX_STREAMS`) is fixed in C: lazy local metadata, eager peer-range
materialization, close-time `MAX_STREAMS`, final-size credit, RX
`STREAM_LIMIT_ERROR`, and a configurable tombstone before reap (default 10s,
at least 2×srtt). Direction/frame-state enforcement is intentionally omitted,
and the local-ID `STREAM_STATE_ERROR` check is held. The half-open caps are a
later safety-guard phase. **#10** is fixed
in C (`tests/test_transport_params.c`). **#3** is fixed in C:
per-frame admission and TX threshold alerts are covered by
`tests/test_fc_limits.c`. **#6** is fixed in C as well (RFC 9001 A.2/A.5
vectors in `tests/test_crypto_hp.c`). **#5** is closed — not applicable:
mandatory Retry makes §8.1 a structural guarantee (a server con is born
`ADDR_VALIDATED`), so the `amp_*` meters and the log-only stub were dead code
and have been removed. **#4** and **#11** are committed (`6cd7b46`,
`3b77e99`). **#9** is fixed (see its entry), and **#15** was verified closed by
a live `h3_client` fetch of rfc9114.txt on 2026-11-30 (3/3 clean).

**#38** was found while writing the #12 harness and has since been fixed
(`31c0b99`); its regression case lives in `tests/test_fc_limits.c`.

## Later improvement

Not a bug.

The 1-RTT spin bit (RFC 9000 §17.4) is driven. The server copies the bit
from a packet that raises the high-water packet number; the client stores
the inverse; a 1-RTT send writes that stored value. It is not a sample
and it does not feed the retransmit timer.

A smoothed RTT is kept from ACK send times (RFC 9002 §5.3: the first
sample is the value, then 7/8 old + 1/8 new). 0 means no estimate yet:
`retransmit_initial` (0.5s) stands in. A sample is taken only when the
ACK's largest packet number is new in that space and an ack-eliciting
frame with that number still has a send time. Packet number 0 is not
sampled; the stored largest starts at 0. Ack delay is not subtracted.
`_maint_retransmit` waits `4 * SRTT * attempts`, floored at
`retransmit_min` (1ms) and capped at 60s. Retries do not stop, and a
missing ACK does not close the connection; the idle reap still does.
Closing drain stays `retransmit_initial * 3`. There is no disable switch.

# YAWT release notes

**December 9, 2026**

This release documents forty-four correctness and interop fixes to the C
library, found during the Rust-port review and through git-history
analysis of the QUIC, TLS, HTTP/3, and WebTransport layers. Every fix
listed below was verified present in the code, covered by tests, and
exercised by a full build: the complete test suite (unit tests plus the
flow-control, stream-lifecycle, HTTP/3, and WebTransport integration
tests) passes at commit `69c57f6`, and a live HTTP/3 download of RFC 9114
from rfc-editor.org completes cleanly — HTTP 200, full body, no protocol
violation — at commit `556c393`, which differs from `69c57f6` only by the
removal of debug prints.

## QUIC wire format and packet handling

- The frame parser now handles ACK_ECN, NEW_TOKEN, STREAMS_BLOCKED, and
  RETIRE_CONNECTION_ID instead of tearing down the connection; an ECN
  echo's acknowledgment is processed (its ECN counts are ignored).
- A frame of unknown type now closes the connection with
  FRAME_ENCODING_ERROR and names the offending type, as RFC 9000 §12.4
  requires, rather than PROTOCOL_VIOLATION.
- Received ACK frames are range-validated — a malformed range closes the
  connection with FRAME_ENCODING_ERROR instead of underflowing — and
  sent ACKs no longer claim the whole 0..largest prefix: only the largest
  received packet number is acknowledged.
- Packet numbers are tracked as 64-bit through a rolling window: packet
  number 0 is no longer discarded as a duplicate, reordered packets
  inside the window are accepted, and the connection closes without a
  CONNECTION_CLOSE once 2^62−1 packets have been sent, per §12.3.
- PING is permitted in Initial and Handshake packets.
- The datagram receive path checks the connection-creation result before
  using it, fixing a use-before-null-check on unknown-DCID packets.
- Padding handling now agrees with peers that set a shorter Initial
  length than the datagram carries, and the §4.5 final-size rules for
  RESET_STREAM are enforced.

## Flow control

- Send admission is per STREAM frame against that stream's own window;
  a full connection-level queue no longer stalls every stream.
- Flow-control accounting is split from the old anti-amplification
  counters, which were removed. The §8.1 three-times limit is enforced
  structurally: servers only accept Retry, so validated connections are
  born address-validated.
- Receive-window growth is driven by delivered (in-order) offsets rather
  than the highest offset seen, and advertised credit is capped (16 MiB
  per connection, 8 MiB per stream by default), so packet loss can no
  longer fill the reorder buffer and trip a false protocol violation
  against an honest peer.
- Hard flow-control limit checks run before any window auto-raise, so an
  overshoot is never forgiven by the raise.
- DATA_BLOCKED and STREAM_DATA_BLOCKED events now report the receive
  side with our advertised limit and receive counters.
- Initial per-stream limits are chosen from the correct transport
  parameter pair for direction and initiator, including the zero-credit
  case for send-only unidirectional streams.
- Credit accounting counts each byte offset exactly once; retransmits
  and overlapping data are not counted twice.
- Overlapping or repacketized STREAM frames are trimmed to the delivery
  cursor before being metered or delivered.

## Stream lifecycle

- Stream metadata is allocated lazily on first send and eagerly for
  peer-opened stream ranges per §2.1, and reclaimed after close with a
  configurable grace period (default 10 seconds, never less than twice
  the smoothed RTT). MAX_STREAMS is granted to the peer when streams
  close, a RESET_STREAM final size returns unspent credit, and opening
  more streams than the peer allows closes the connection with
  STREAM_LIMIT_ERROR before any metadata is allocated.
- In a multi-chunk stream write, chunks after the first no longer carry
  doubled offsets, so large writes reassemble correctly.
- A zero-length write with FIN, and a header-only unidirectional stream
  whose type prefix consumes the whole buffer, now encode successfully.

## Retransmission and keepalive

- Retransmission never gives up and leaves the connection half-open:
  backoff grows linearly with RTT (four times SRTT times the attempt
  count, floored at the configured minimum and capped at 60 seconds),
  and a genuinely silent peer is reaped by the idle timeout.
- Handshake-level frames are no longer retransmitted after their keys
  are discarded.
- A connection's idle timeout and keepalive state are armed at
  creation, so a connection that never receives valid data still times
  out, and keepalive pings only start after the handshake completes.

## TLS and crypto

- Header protection uses the cipher that matches the negotiated AEAD:
  AES for the AES-GCM/CCM suites, and raw ChaCha20 with the RFC 9001
  sample layout for ChaCha20-Poly1305 — previously it always used
  AES-128. Verified against the RFC 9001 A.2 and A.5 test vectors.
- AEAD nonces are built from the reconstructed full packet number, not
  the truncated on-wire form.
- Out-of-order CRYPTO frames are buffered and re-scanned until a pass
  makes no further progress, and CRYPTO for an already-retired key
  phase is ignored instead of failing the connection.
- TLS 1.3 middlebox compatibility mode is disabled, per RFC 9001 §8.4.
- disable_active_migration is sent by servers only, and TLS extensions
  are placed in ClientHello versus EncryptedExtensions by role.
- Transport parameters are encoded with varint IDs and lengths as
  GnuTLS requires, and max_udp_payload_size and
  active_connection_id_limit are included in what we send.

## Transport parameters and connection IDs

- Peer transport parameters are fully validated before use: TLV
  structure, duplicates, the §18.2 value ranges (minimum UDP payload
  size, ACK delay exponent and delay, connection-ID limit, stream
  limits), server-only parameters, preferred_address structure, and the
  §7.3 initial-connection-ID binding. Parameters are published only
  when the whole set validates.
- Connection IDs longer than 20 bytes are rejected rather than
  truncated, everywhere they are set. A NEW_CONNECTION_ID carrying an
  oversized CID closes the connection with PROTOCOL_VIOLATION; only an
  oversized DCID/SCID in a long header is silently dropped, before
  authentication.

## HTTP/3 and QPACK

- QPACK instruction encoding packs prefix integers and static-table
  references correctly.
- Field names emitted by the library are lowercase on the wire.
- H3 control, QPACK, and request streams all draw their IDs from the
  connection's stream allocator instead of hardcoded numbers, so they
  can no longer collide with application streams.
- Per-frame payload buffering is safe across dispatch: each frame's
  blob is destroyed or reset after the frame is handled instead of
  being reused across frames.
- The bundled h3_client now completes live downloads from
  rfc-editor.org end to end.

## WebTransport

- The session/stream signal is encoded as a varint, not a raw byte,
  matching the HTTP3 transport draft.
- The CLOSE_SESSION capsule's application error code is parsed as a
  fixed 32-bit big-endian integer per draft-15 §6, not as a varint.

## Retry and handshake robustness

- One process can now host both ends of a connection. Connection lookup
  is by locally minted CID only, and role-gated endpoint objects decide
  which packets take the Retry path, which may be accepted, and which
  are subject to the §14.1 minimum-size discard rule.
- A client ignores a Retry that arrives after the server's Initial has
  already been seen (§17.2.5.2), and both sides discard an Initial
  whose cleartext SCID changed without closing on the failed AEAD.
- A server with a zero-length SCID no longer fails initial-SCID
  validation, and Initial key derivation accepts Retry connection IDs
  of any length from 0 to 20 bytes, with the §17.2.5 minimum-length
  rules enforced on the Retry token path.
- The receive entry point requires a valid endpoint and peer address
  and returns error codes for bad input, and connection initiation
  requires the client role.

---

Full per-fix detail — root causes, RFC references, and test coverage —
is preserved in this repository's git history. The ledger these notes
replace, `C_BUGS_ADDRESSED.md`, remains viewable via
`git log --oneline -- C_BUGS_ADDRESSED.md` and
`git show <commit>:C_BUGS_ADDRESSED.md`.
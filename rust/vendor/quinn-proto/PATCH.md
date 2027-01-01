# XRustCore patch: quinn-proto 0.11.19

Source: `quinn-proto-0.11.19.crate` from crates.io, SHA-256
`0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`
(`quinn-rs/quinn` commit `8192ed399a26a6e8f0aba43d10ec8badaa5b905e`,
subdirectory `quinn-proto`). Upstream `src/`, normalized manifest and
[MIT](LICENSE-MIT) / [Apache-2.0](LICENSE-APACHE) licenses. The workspace
uses `[patch.crates-io]` and its own lockfile. This non-publishable crate
is excluded from workspace membership so its standalone development
dependencies are not pulled into XRustCore's dependency graph.

## Local modifications

- `Cargo.toml`, `src/{lib,varint}.rs`, `src/connection/{mod,send_buffer}.rs`:
  forbid unsafe code. `VarInt::from_u64_unchecked` retains its name and
  checks the caller's existing range precondition in a safe `const fn`.
- `src/congestion.rs`, `src/connection/{mod,packet_builder,paths}.rs`:
  `Controller::packet_controller()` defaults to `None`. Opting in replaces
  batch callbacks and Quinn pacing with `PacketController`: check the window
  and timer between datagrams (including GSO), charge actual packet sizes,
  report ordered loss/ACK lists with pre-event flight and new RTT samples.
  ACKs and PTO probes can still make progress. `RttEstimator` exposes the
  latest and smoothed readings.
- `src/config/transport.rs`, `src/connection/{mod,packet_builder,spaces,chrome}.rs`:
  `quic_go_packetization(chrome)` shares outgoing packet numbers while
  retaining per-space recovery and protection. Chrome mode selects short
  numbers and randomizes client Initial CRYPTO, PING and padding frames,
  including retransmission of split ranges. The client sends the Initial
  ACK, Handshake ACK and Finished in separate datagrams. The application
  packet number filter tracks four random/PTO skips for ACK checks,
  with quic-go's 256 to 131072 packet period. Per-space send ordinals
  exclude skips and other encryption levels from loss distance. This
  profile keeps the fixed bit set and the spin bit clear.
- `src/crypto/rustls.rs`: client and server `start_session_with_params`
  passes already encoded transport parameters to rustls, preserving unknown
  TLVs and order. Local deprecation annotations cover two upstream rustls APIs.
- `src/connection/streams/{mod,recv,state}.rs`, `src/connection/datagrams.rs`
  and `src/config/transport.rs`: optional `receive_window_limits` for RTT-based
  credit growth and `datagram_send_queue_limit` for frame-count backpressure.
- `src/connection/{mod,streams/mod,streams/state}.rs`: allocate remote stream
  slots on first frame, accept or direct stream handle access (including
  before a rejected 0-RTT stream is reopened), instead of
  preallocating and iterating up to the configured limit. Track touched IDs
  in ranges to preserve closed streams and cap cumulative MAX_STREAMS at
  2^60. This permits Go-sized incoming stream limits without proportional
  handshake memory or CPU cost.
- `src/config/mod.rs`, `src/endpoint.rs`: `send_stateless_resets(false)`
  disables responses to unknown connections. Peer resets are still accepted.
- `src/config/mod.rs`, `src/{endpoint,shared,connection/mod}.rs`: opt-in
  `direct_rebinding` follows authenticated short packets without a path probe
  or CID change. Carry each datagram's local destination through coalesced
  packet handling so a wildcard listener changes its reply source along with
  its remote peer, like quic-go `ChangeRemoteAddr(addr, info)`. Neither
  address changes on failed authentication, malformed frames or replay.
- `src/connection/{mod,paths,go_recovery}.rs`, `src/congestion.rs`: quic-go
  RTT samples, handshake idle and total deadlines, receive-driven keepalive,
  initial PTO, capped backoff, 1-RTT probe PN gap, STREAM and CRYPTO probe
  retransmission, adaptive loss thresholds and late loss reports for Reno
  undo. `src/endpoint.rs` reports TLS
  initialization errors instead of unwrapping in the client adapter.

Hysteria, XHTTP and MASQUE opt into receive window tuning. Lazy stream
allocation applies to all connections. The other profile switches are
Hysteria-specific. See also `../rustls/PATCH.md`.
For upgrades compare `src/` and `Cargo.toml` against the pinned archive, reapply
these changes and check `cargo tree -i quinn-proto` for a single resolved copy.
From `rust/`, run `cargo test -p xrustcore-transport --lib quic::` and
`cargo test -p xrustcore-transport --test hysteria --test xhttp --test masque`.
For upstream tests, use a standalone copy with the archive's `Cargo.lock` and
`cargo test --locked --lib --no-default-features --features rustls-ring`.

## quic-go notice

Initial framing, packet number sizing and window rules follow
`github.com/apernet/quic-go` at `2895f039137a`.

MIT License

Copyright (c) 2016 the quic-go authors & Google, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

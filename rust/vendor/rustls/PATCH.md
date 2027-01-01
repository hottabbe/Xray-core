# XRustCore patch: rustls 0.23.49

Source: `rustls-0.23.49.crate` (crates.io SHA-256
`4f50569e424c72a5b49c9f321ca3ecde65f8eb362d4e4c97d651575eb6bec11f`).
Upstream `src`, build script, licenses, README and normalized manifest
without example and benchmark targets. Excluded from the workspace; the
workspace lockfile and `[patch.crates-io]` select this copy for Quinn too.

Diff against the archive on upgrade:

- `client/{builder,client_conn}.rs`: off-by-default, per-dial
  `ClientConfig::enable_chrome_quic`. Accept fresh GREASE ECH and anchor IDs,
  order suites, configure key exchange groups and disable resumption/0-RTT.
- `client/hs.rs`: shape the typed TLS 1.3 QUIC offer before transcript
  hashing, per `apernet/quic-go` `2895f039137a`'s `chromeQUICClientHelloSpec`.
  The normal ECH and HelloRetryRequest paths retain precedence. No raw
  handshake substitution, secret extraction or change of verifier.
- `client/tls13.rs`: reject CertificateVerify schemes outside this narrower
  offer, in addition to the existing TLS 1.3 and verifier checks.
- `msgs/{enums,handshake}.rs`: ALPS and trust anchor payloads, and shuffle
  **GREASE** ECH with other extensions. Real ECH retains rustls ordering.

The hybrid implementation and strict Brotli decoder live in the workspace.
Run `cargo test --locked -p xrustcore-transport --lib quic::` and the
Hysteria integration and Go interop tests after rebasing.

## Stream profiles and Go group order

- `client/{builder,client_conn,browser,hs}.rs`, `lib.rs`: optional, per-dial
  `BrowserHello` applies the public uTLS layout before ECH sealing, PSK binders
  and transcript hashing. The transport clones the cached config, sharing
  its verification policy and session store, then generates a fresh layout.
  QUIC uses its separate path. Real ECH takes precedence over GREASE.
- `msgs/{enums,handshake}.rs`: order typed extension slots and a limited set
  of supplemental browser payloads; keep rustls-owned SNI, ALPN, tickets,
  key shares, HRR cookie and trailing PSK. Both ALPS codepoints are typed.
- `client/{tls12,tls13}.rs`: enforce the advertised signature list in
  addition to existing checks, start the preset's shares and answer negotiated
  h2 ALPS with empty client settings. Legacy wire IDs do not add cipher,
  signature or protocol implementations to the provider.
- `server/{builder,server_conn,hs}.rs`: opt-in `go_group_order` selects a
  mutual TLS 1.3 group by PQ, share availability and provider order; TLS 1.2
  follows client order. Defaults are unchanged for other rustls consumers.

Recheck `xrustcore-utls`, `xrustcore-tls`, and `xrustcore-transport --test tls`
including `profiles::go_crypto_tls_groups_both_directions` (`--ignored`, Go
1.27+). The normalized first-flight tests compare stream offers to uTLS
a13c59ffe98b. Explicit protocol/crypto limits and carrier ALPN can narrow a
preset; randomized offers use uTLS-style weights rather than its exact PRNG.

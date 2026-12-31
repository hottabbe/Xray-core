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

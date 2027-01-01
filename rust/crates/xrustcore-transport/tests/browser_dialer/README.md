# XHTTP browser dialer probes

Set `XRAY_BROWSER_DIALER=127.0.0.1:8080` and open `http://127.0.0.1:8080/`.
The page registers an idle WebSocket. The client sends one task to each
socket; upstream DNS, TLS, ALPN and Fetch policy belong to the browser. The
outbound's XHTTP host (then TLS `serverName`, then destination address) supplies
the URL host. A port in the configured authority takes precedence over the
outbound port. The download endpoint, if configured, makes its own selection.
REALITY uses the native client.

## Wire contract

| Task | Local WebSocket traffic |
|---|---|
| Go-compatible `WS` | JSON, browser `ok`, bidirectional WebSocket messages |
| Go-compatible `GET` with `streamResponse: true` | JSON, browser `ok`, binary download, close |
| Go-compatible packet with `streamResponse: false` | JSON, browser `ok`, one binary message (even if empty), browser `ok` or `fail`, close |
| Streaming extension with `streamRequest: true` | JSON, browser `ok`; the client sends binary request chunks and a final text `end`, each acknowledged by the browser's text `ack`. The browser sends text `end` when the response ends, or `error: …` on failure. |

For `streamRequest: true, streamResponse: true`, each client text `pull` grants
credit for one nonempty binary response chunk of up to 64 KiB. Request chunks
have the same limit and at most one is outstanding. The browser may report
response EOF independently of request EOF; a final `pull` can race that EOF.
The WebSocket remains open until both directions finish. For `stream-up`,
`streamResponse` is false on the upload task and a separate legacy GET
carries the downlink. The upload worker consumes the upstream response
without sending its padding to the tunnel. Error text is never tunnel data.

## Repeatable checks

From `rust/`, with Node 22 or later:

```sh
cargo test --locked -p xrustcore-transport --test browser_dialer -- --include-ignored
cargo test --locked -p xrustcore-runtime --test vless xhttp_browser -- --include-ignored
```

`page_probe.mjs http://127.0.0.1:8080/` runs the actual served page's script
over WebSockets, with Node Fetch held to half-duplex response timing.
`duplex_probe.mjs http://127.0.0.1:8080/` is a `stream-one` bridge that uses
Node's HTTP/2 client and can exchange data with a real XHTTP listener before
either side sends EOF. It uses h2c for an `http:` upstream and verifies
certificates normally for an `https:` upstream. Neither Node probe measures
Chrome's TLS fingerprint or HTTP behavior.

From the repository root, against this checkout's Go Xray/Hray:

```sh
go test ./transport/internet/splithttp ./transport/internet/browser_dialer
go run ./rust/crates/xrustcore-transport/tests/browser_dialer/go_probe.go
```

The Go probe checks the legacy task JSON, first header value/referrer and
last duplicate cookie, binary and text ACKs, rejected packet status, WS
early data, and Go's rejection of both streaming upload variants.

## Live Chromium boundary

Use the served page with a Chromium build and a trusted HTTPS XHTTP listener
negotiating HTTP/2 (or HTTP/3). Chromium Fetch rejects streaming uploads over
HTTP/1.x and only exposes a response after the upload finishes. `stream-up`
uses two requests so that the download can arrive during an open upload.
For `stream-one`, the served page rejects the task immediately instead of
leaving the connection waiting for a response the Fetch API cannot deliver.
The full-duplex bridge exercises that mode through the same local task
endpoint.

To observe a live run in DevTools, start Chromium with a fresh profile,
`--remote-debugging-port=9222`, and the dialer URL. On the page's Network tab,
inspect `/websocket` messages and the upstream GET and POST, including any
CORS preflight. With an echo target, verify that a response arrives before the
client half-closes and another can arrive after it half-closes. Redirects use
normal Fetch behavior for legacy tasks; streaming uploads reject redirects.
Chrome's cookie jar and forbidden-header rules still apply:
`document.cookie` is scoped to the page's host, so the page cannot install
task cookies for an unrelated upstream host. Prefer path/query metadata for
cross-host browser tasks. No Chromium executable was available for the
automated run in this worktree.

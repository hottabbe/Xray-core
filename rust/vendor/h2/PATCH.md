# h2 0.4.21 — browser client wire profiles

Source: the crates.io `h2` 0.4.21 package (MIT), checksum
`b634322c4924093fe6a6e05ecbe5717cd3c6014934455f4ae8e5cf14ba3264a8`.

The public upstream builder can set several individual HTTP/2 settings, but
cannot send setting 9, use Firefox's distinct SETTINGS and stream receive
windows, write an outbound HEADERS priority, or control the request header
order and HPACK representations. Its encoder is capped at 4096 bytes.

The local changes are selected by `client::Builder::browser`; clients using
the upstream builder defaults and the server encoder keep their normal wire
behavior. The separate `encoder_header_table_size` builder method allows an
explicit encoder limit without changing the decoder setting.

- Chromium, Firefox and Safari preface, SETTINGS, connection/stream flow
  control, stream IDs and HEADERS priorities follow `common/http2` in the
  Go reference. Firefox and Safari also use the reference DATA frame caps.
- Request pseudo-headers, cookie splitting, regular header order, literal
  and indexing policy, and when Huffman is used follow Go's
  `common/http2/httpcommon` and `xnet/http2/hpack`. Explicitly sensitive
  caller values remain never-indexed.
- Browser clients ignore unknown peer SETTINGS and acknowledge the frame.
  An unexpected duplicate ACK closes the browser connection, as Go does.
  The normal GOAWAY handling still retires the connection while leaving
  accepted streams in flight.
- The client exposes received-frame time, active streams, and whether a
  sender is retired so the shared client can implement Go's read-idle PING
  and connection idle timeout without a second HTTP/2 codec. PING accepts
  an opaque payload for randomized health-check requests.

The reference captures and byte-for-byte regression are under
`rust/crates/xrustcore-util/tests/fixtures/browser_h2.*` and
`rust/crates/xrustcore-util/tests/browser_h2.rs`.

These are HTTP/2 frame and header profiles. Safari's 128 KiB TLS write
grouping is not reproduced by this patch. Firefox and Safari omit the advertised
MAX_HEADER_LIST_SIZE, but keep a local 10 MiB decoder safety limit.

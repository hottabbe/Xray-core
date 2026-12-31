# XRustCore patch

Source: [hyper-util 0.1.23](https://crates.io/crates/hyper-util/0.1.23), MIT.

The legacy pooled client accepts a `UserAgentDefaults` request extension. The
client applies it after checking out a connection, so the default matches the
protocol selected by ALPN on both new and pooled connections. The extension
is retained on unsent requests, allowing a retry to select the default again.
Other callers are unaffected unless they insert the extension.

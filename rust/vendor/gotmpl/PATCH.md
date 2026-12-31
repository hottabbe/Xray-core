# XRustCore patch

Source: [gotmpl 0.6.1](https://crates.io/crates/gotmpl/0.6.1), MIT, Rust 1.89,
edition 2024. The workspace uses the `std` feature with default features
disabled. No HTML templating, filesystem globbing, serde input, or Go runtime
is used for HTTP headers.

The local changes add a native value adapter for Go kinds, named types,
Stringers, fields and methods. That lets the HTTP outbound model a Destination
as a struct even though a Destination's default formatting is a string.
The patch also validates control-action terminators and variable scope during
parsing, and keeps Go's range-variable and assignment behavior.

`proxy/http/testdata/header_template.json` is checked against Go's actual
`fillRequestHeader` and the Rust evaluator. The engine is not an implementation
of arbitrary Go reflection or every `fmt` formatting combination. The HTTP
adapter exposes the Xray destination model and commonly used nested address
operations; it does not emulate the entire Go net/protobuf reflection API.

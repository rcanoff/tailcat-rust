# Tailcat for Rust

Use [`tailcat-rust`](https://crates.io/crates/tailcat-rust) inside a Tokio application on Linux, macOS or Windows. Import it as `tailcat_rust`. Both the client and the server give you a byte stream implementing `AsyncRead` and `AsyncWrite`.

## Add the crate

```sh
cargo add tailcat-rust
cargo add tokio@1 --features rt,net,time,io-util
```

Check the [compiler and build prerequisites](installation.md#rust). Try [two Rust processes](first-connection.md) or [a Node.js client and a Rust server behind NAT](node-rust-p2p.md) for a complete exchange. See the [Rust API reference](https://docs.rs/tailcat-rust/latest/tailcat_rust/) for details.

The snippets below show the transport calls. In an application, set deadlines for I/O, keep listening for additional clients and check each request against the authenticated peer.

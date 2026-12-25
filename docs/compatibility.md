# Tailcat compatibility

This project targets the classic TCP transport of Go Tailcat v0.8.0. Use a preshared key and a relay map region ID for the broadest compatibility. Hybrid invitations are not supported.

## Pairing constraints

- **Swift** is a client only. It rejects embedded relay addresses. Use a map-based invitation and mutual TLS to the forwarded service.
- **Node.js and Bun** share the same package and require a PSK. A JavaScript server must omit `region` for a Swift peer. A JavaScript client with an embedded region needs independently trusted matching configuration.
- **Rust** can listen or dial. Keep the default PSK and explicit admission policy. Use the same application framing on both sides.

For supported OS versions and CPU architectures, see the [JavaScript platform table](javascript.md#install) and [Swift package requirements](ios.md#add-the-package).

## Which Tailcat project should I use?

| Project | Choose it for |
| --- | --- |
| [Go Tailcat](https://github.com/tailscale/tailcat/tree/v0.8.0) | The upstream protocol reference and Go CLI |
| [tailcat-rs](https://github.com/spullara/tailcat-rs) | The separate `tailcat` crate with CLI tools |
| [tailcat-rust](https://github.com/rcanoff/tailcat-rust) | An embedded Tokio transport with Swift and native JS bindings, tested against Go v0.8.0 classic TCP |

For reproducible measurements install Go and the pinned Rust toolchain, then run `cargo bench --locked --bench transport` from the repository root. Compare the same revision, machine, path and buffer size. The [historical comparison](https://github.com/rcanoff/tailcat-rust#compatibility-and-measurements) predates configurable buffers; the current harness does not rebuild the older port.

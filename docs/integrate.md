# Integration checklist for coding agents

Use this guide when adding authenticated TCP streams to an app, not for modifying the transport repository.

1. Identify the runtime and role. Rust: `cargo add tailcat-rust`, import `tailcat_rust`, use the host Tokio runtime. Node.js and Bun: install `tailcat-napi`, use the bundled TypeScript declarations. Swift: add `https://github.com/rcanoff/tailcat-rust.git` via SwiftPM, select `Tailcat`, client forwarding only. Do not substitute `tailcat` or assume a CLI is installed.
2. Check installed versions against their own releases. Rust, Swift and npm version independently. Use the matching tagged docs, not an unreleased API from main.
3. Choose an application protocol before writing code. For [Node.js to Rust behind NAT](node-rust-p2p.md), use the runnable `ping` and `pong` example. For other pairings check [cross-language interoperability](interop.md). Bound each read and set a deadline. Test a split response and EOF, not just connect success.
4. Store one persistent identity per endpoint in secure storage. Authenticate public key exchange, allow only enrolled peers and protect PSK invitations like passwords. Never log invitations, private keys or payloads. Treat relay addresses as untrusted until matched against independent configuration.
5. Start listening before handing out the invitation. Dial the same virtual port and check the peer identity. Authorize each operation. For a [Node.js or Bun server with a Swift client](guide.md), use `Server.start({ identity, signal })` without `region` and omit `relayMapURL` on Swift for the default map. Swift rejects embedded relays. Require mutual TLS through the loopback forward.
6. Test an unregistered peer, a revoked peer and interrupted delivery. Use a private test relay where both peers support it. Node.js and Bun servers have no private map option for Swift clients; do not add `region` for this pairing. Replace the invitation after each JS server restart. Verify no side effect is repeated after reconnect. Release streams and close endpoints. Report runtime, version, path and test results without secrets.

For a complete SwiftUI client and Node.js service with mutual TLS, use the [iPhone and Ollama example](iphone-ollama.md). It shows how to authenticate the Mac by service name, bound the request and detect a truncated stream.

Use the [Context7 library ID](context7.md) for targeted retrieval or the [machine-readable documentation](machine-readable.md) for a direct Markdown index.

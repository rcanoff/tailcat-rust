# Changelog

## Swift 0.2.2

- Fix a stall while waiting for end-of-stream after parallel transfers. Pace large writes when all streams use the relay to reduce packet loss and retransmission delays under load, at the cost of lower peak throughput on fast relays.

## Rust 0.2.2

- Pace large TCP writes when all streams use the relay. This reduces packet loss and long waits for retransmissions under load, at the cost of lower peak throughput on fast relays.
- Fix a stall that could reset a stream after all bytes arrived but the peer was still waiting for end-of-stream during parallel transfers.
- Distinguish a slow reply from a shutdown timeout after the client receives it in Rust interoperability tests.
- Update the crates.io description and keywords, link the [cross-platform guide](https://rcanoff.github.io/tailcat-rust/) and expand the [Rust API documentation](https://docs.rs/tailcat-rust/0.2.2/tailcat_rust/).

## npm 0.3.2

- Link the npm listing to the [Node.js and Bun documentation](https://rcanoff.github.io/tailcat-rust/javascript/), update search keywords and expose the bundled TypeScript declarations in the package's `types` field.
- Explain how to [pair a Node.js or Bun server with a Swift client](https://rcanoff.github.io/tailcat-rust/guide/#how-do-i-pair-a-nodejs-or-bun-server-with-a-swift-client) and choose a `drain()` timeout for large transfers.
- Fix a stall while waiting for end-of-stream after parallel transfers.
- Pace large writes when all streams use the relay. This reduces packet loss and retransmission delays under load, at the cost of lower peak throughput on fast relays.

## npm 0.3.1

- Add npm search keywords to [`tailcat-napi`](https://www.npmjs.com/package/tailcat-napi). The API and transport are unchanged.
- Publish the package and all five native add-ons with npm provenance linking them to the GitHub release workflow.

## npm 0.3.0

First release of [`tailcat-napi`](https://www.npmjs.com/package/tailcat-napi) for Node.js 22.14+ and Bun 1.4.2+, tested against Tailcat Go v0.8.0.

- Open encrypted, authenticated TCP streams with `Client` and `Server`. Servers deny peers by default. Allow or revoke individual identities at runtime.
- Use Node.js duplex streams with backpressure and half-close support. Cancel pending connections with an `AbortSignal`.
- Install prebuilt add-ons for macOS and Linux (arm64 and x64, glibc 2.35+ on Linux) and Windows (x64). The package includes TypeScript declarations and supports ES modules and CommonJS.

## 0.2.1

- Closing or dropping an endpoint now sends a best-effort reset for open TCP streams. Repeatedly opening and releasing Swift tunnels with the same identity could exhaust the server's eight stream slots and make the next request fail.

## 0.2.0

- Add the `Tailcat` Swift package for iPhone, iOS Simulator and macOS. Xcode downloads the signed client from the same release as the Rust crate. Apps no longer need a Rust toolchain to use the client.
- Connect with a persistent identity, forward a service to a loopback port and signal network changes from Swift. Keep application authentication on the forwarded connection.

## 0.1.1

- Fix relay connections on iOS when no filesystem CA bundle is available. Relay TLS uses the Mozilla roots from `webpki-roots` on iOS. Other platforms still use native roots.

## 0.1.0

First release of the Rust library for authenticated TCP streams, tested against Tailcat Go v0.8.0.

- Open authenticated Tokio TCP streams with classic invitations. A server accepts no identities by default. Allow or revoke individual peer keys at runtime.
- Wait for authenticated tunnel traffic before sharing endpoints or probing a peer. Under registration pressure replace unverified peers first. Match direct routes to the specific node and pending transaction, not just the discovery key.
- Limit automatic candidate probes per identity. Set `block_local_probes` on either endpoint to exclude loopback and link-local candidates without disabling LAN connections.
- Reject invitations that would exceed the 64 KiB limit when re-encoded. Wipe owned identity and preshared keys on drop.
- Reserve at most eight stream slots per peer by default. Incomplete inbound handshakes expire after five seconds. Check `PeerStatus::tcp_streams` for the number of slots an identity holds.
- Connect through TLS DERP, upgrade to a verified direct UDP path when possible, and return to the relay when it expires. Support an explicit HTTP CONNECT proxy and a WebSocket relay fallback.
- Use Tailcat-compatible STUN requests to discover public UDP endpoints and select a relay region.
- Choose TCP buffers independently on clients and servers: 1 MiB per direction by default, or 256 KiB or 128 KiB to reduce memory use.
- Bound connections and stream payload buffers. Cancel pending dials by dropping them, report network changes explicitly and await endpoint shutdown.
- Keep half-closed streams usable for delayed replies, reclaim abandoned streams and report available TCP slots separately from active connections.
- Resume transfers when both peers fill their TCP buffers before reading, even if one peer starts writing later.
- Apply one deadline to `drain_tcp`, including queueing and local relay writes. Dropping a drain no longer leaves a separate pending request behind.
- Let late relay reconnections prove liveness before the original timeout, reclaim idle registrations when full, and choose up to three eligible STUN targets per IP family.
- Distinguish local network setup failures, relay setup timeouts, proxy refusal and exhausted ping capacity without including connection details in errors.
- Include a paired client and server example and distribution notices. There is no Go runtime, CLI, application protocol or background service.

### Migrating from earlier source revisions

- Use stable Rust 1.100.1 or later to build the library. The minimum now matches the pinned development toolchain.
- Exhaustive `ServerConfig` literals must supply `tcp_buffer_size`, `max_streams_per_peer` and `block_local_probes`. Use `..Default::default()` for 1 MiB buffers, eight slots per peer and local discovery. Use `max_streams_per_peer: std::num::NonZeroUsize::new(32)` only if a trusted peer may use every slot. Existing `ClientConfig::new` calls need no changes.
- For a supplied PSK, change `Some(bytes)` to `Some(bytes.into())`. `PresharedKey` is no longer an implicitly copied array. Callers remain responsible for their original key bytes and encoded invitations.
- `PeerStatus` literals must include `tcp_streams`, and `RuntimeStatus` literals must include `available_tcp_slots`. Include the new fields or use `..` in patterns. Read the available slot count rather than subtracting the active count from 32.
- Review retry policies: local socket and route setup failures now return `NetworkUnavailable` and relay setup deadlines return `TimedOut` instead of `RelayUnavailable`. A full ping queue now returns `Capacity` instead of `DiscoveryFailed`.

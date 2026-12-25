# Tailcat for Rust, Swift, Node.js and Bun

[![crates.io](https://img.shields.io/crates/v/tailcat-rust)](https://crates.io/crates/tailcat-rust)
[![npm](https://img.shields.io/npm/v/tailcat-napi)](https://www.npmjs.com/package/tailcat-napi)
[![Rust API](https://docs.rs/tailcat-rust/badge.svg)](https://docs.rs/tailcat-rust/)
[![CI](https://github.com/rcanoff/tailcat-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/rcanoff/tailcat-rust/actions/workflows/ci.yml)
[![BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue)](https://github.com/rcanoff/tailcat-rust/blob/main/LICENSE)

**Connect two apps across networks without opening an inbound Internet port.** Embed encrypted, authenticated TCP streams in your app. No VPN setup, separate daemon or account required.

Pair an iPhone with a service on your Mac, or stream data between two workers behind NAT. A relay carries encrypted traffic until a direct UDP path works and serves as a fallback. Your app controls pairing and authorizes each operation.

**Using Node.js and Rust together?** [Connect a Node.js client to a Rust server behind NAT](https://rcanoff.github.io/tailcat-rust/node-rust-p2p/) with `tailcat-napi` and `tailcat-rust`. Run both apps without Go, the Tailcat CLI or port forwarding.

## Choose your runtime

| Runtime | Package | Client | Server | Supported targets |
| --- | --- | --- | --- | --- |
| Rust 1.100.1+ | `tailcat-rust` | Tokio stream | Yes | Linux, macOS, Windows |
| Swift 6 | `Tailcat` | Loopback forwarding with application mTLS | No | iOS 16+, macOS 13+ |
| Node.js 22.14+ | `tailcat-napi` | Duplex stream | Yes | macOS and Linux x64/arm64, Windows x64 |
| Bun 1.4.2+ | `tailcat-napi` | Duplex stream | Yes | Same as Node.js |

Linux add-ons require glibc 2.35+. Both JavaScript runtimes include TypeScript declarations. No browser support.

[Run the Rust examples](https://github.com/rcanoff/tailcat-rust#pair-two-processes) · [Swift quickstart](https://github.com/rcanoff/tailcat-rust/blob/main/docs/ios.md) · [Node.js and Bun quickstart](https://github.com/rcanoff/tailcat-rust/tree/main/node#readme) · [Pair different runtimes](https://github.com/rcanoff/tailcat-rust/blob/main/docs/guide.md)

This independent implementation targets the **classic TCP transport** of [Tailcat Go v0.8.0](https://github.com/tailscale/tailcat/tree/v0.8.0). It is not a Tailscale client, CLI or MCP server. Hybrid invitations are not supported.

## Installation

### Rust

Use **stable Rust 1.100.1 or later**, a native C toolchain for AWS-LC, and a Tokio runtime with I/O and timers enabled. Avoid nightly builds of the locked dependencies ([RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)). Go is only needed for reference tests and benchmarks.

```sh
cargo add tailcat-rust
cargo add tokio@1 --features rt,net,time,io-util
```

### Swift for iOS and macOS

Use Swift 6 with iOS 16 or macOS 13 or later. In Xcode, add `https://github.com/rcanoff/tailcat-rust.git` and select **Tailcat**. Choose a published release starting at `0.2.0` with a signed XCFramework attached. Swift Package Manager checks the archive against the manifest. App builds need neither Rust nor CMake.

The Swift client accepts PSK invitations with a relay map region and opens a loopback listener for one remote TCP port. Other local processes can reach it. **Require mutual TLS to the remote service** and keep the tunnel alive until requests finish. Follow the [Swift examples and troubleshooting guide](https://github.com/rcanoff/tailcat-rust/blob/main/docs/ios.md). For a compatible invitation, use a map region, not the embedded relay destinations in the file-based examples.

### Node.js and Bun

Install [`tailcat-napi`](https://www.npmjs.com/package/tailcat-napi) with `npm install tailcat-napi` or `bun add tailcat-napi`. See the [package README](https://github.com/rcanoff/tailcat-rust/tree/main/node#readme) for supported platforms and examples.

## Pair two processes

In a [source checkout](https://github.com/rcanoff/tailcat-rust), run `cargo build --locked --examples` on each machine. Start each binary from a **fresh, owner-only directory** outside source control. Use an authenticated channel to transfer files. Never send a complete invitation through logs, shell arguments or issue trackers.

1. Start `/path/to/target/debug/examples/client /trusted/region.json`. It generates an identity in memory and writes exactly 32 raw public-key bytes to `client.pub`. Copy that file to the server's private directory, verifying who supplied it.
2. Start `/path/to/target/debug/examples/server /trusted/region.json` there. It allows only that key, listens on virtual TCP port 4433 and writes `invitation.tc`. Copy that file **confidentially** to the client within two minutes. It contains a preshared key (PSK).
3. Press Enter in the client. It sends five bytes, half-closes and checks a five-byte response through EOF. Both processes report the selected path and close. Remove the private directories afterwards. On Windows append `.exe` to the binary names and restrict directory access with ACLs. The examples create new files only; on Unix their mode is 0600.

Provide the same trusted DERP region independently to both sides. Use one JSON `Region` object with a `Nodes` array of TLS relay nodes, not a whole map. The client checks the hosts, ports, IP overrides and certificate names or pins before approving embedded destinations. To choose the default public map instead, pass `--public-map` **in place of** the region path on both sides. Use only relays whose terms permit your traffic.

## Embed the library

An application can register a client key out of band, then accept the resulting stream on the server:

```rust
use tailcat_rust::{Admission, PeerKey, Server, ServerConfig};

async fn listen(authorized: PeerKey) -> tailcat_rust::Result<()> {
    let server = Server::start(ServerConfig {
        admission: Admission::Only([authorized].into()),
        ..Default::default()
    }).await?;
    let mut listener = server.listen(4433).await?;
    // Transfer server.address().encode() privately to the authorized client.
    let stream = listener.accept().await?;
    assert_eq!(stream.peer_key(), authorized);
    // Apply application authorization before handling a request.
    drop(stream);
    server.close().await
}
```

On the other side, reuse the enrolled identity. This example accepts map-based invitations only; embedded relays remain blocked. Keep the client alive while using the stream.

```rust
use tailcat_rust::{Address, Client, ClientConfig, Identity, Stream};

async fn dial(invitation: &str, identity: Identity) -> tailcat_rust::Result<(Client, Stream)> {
    let mut config = ClientConfig::new(Address::parse(invitation)?);
    config.identity = identity;
    let client = Client::connect(config).await?;
    let stream = client.dial(4433).await?;
    Ok((client, stream))
}
```

Both sides get a Tokio `AsyncRead + AsyncWrite` stream, not a message protocol. The examples show framing and bounded reads.

- `Client::connect` confirms a relay registration reply, **not** a matching PSK or an open service. Wait for a successful dial before sending application data. Endpoint lists and direct UDP probes wait for authenticated tunnel traffic. `client.disco_ping()` requests tunnel authentication without opening a service. Status and path snapshots can include private network addresses; keep them out of public logs.
- Embedded relays are denied before DNS or dialing. Check **every** destination in `Address::embedded_region()` against independent policy before calling `ClientConfig::approve_embedded`. Do not approve a host, IP override or certificate pin just because an invitation contains it.
- Endpoints generate fresh identities by default. For persistent pairing, store `Identity::export_secret()` securely and restore it with `Identity::from_secret`. Set `ClientConfig::identity` on the client. On the server, set `ServerConfig` fields `key: Some(identity)` and `preshared_key: Some(secret_bytes.into())` for a stored 32-byte PSK. Keep the relay selection stable (a positive `region_id` for a map region) or issue a new invitation. The library wipes owned `Identity` and `PresharedKey` values on drop; protect your own copies and invitation strings separately.
- Treat the server's public node key as unlisted, not as a password. No-PSK compatibility requires `disable_preshared_key` and `Address::parse_allowing_no_psk`. **Combining it with `Admission::Any` removes admission control for new identities.** Prefer the default PSK and an explicit allowlist.
- Hybrid invitations return `Error::UnsupportedHybrid`, even when no PSK is required. Neither parser downgrades a hybrid invitation to classic mode.
- Server admission defaults to an empty allowlist. `Admission::Any` is an explicit opt-in. `allow` admits future streams; `revoke` invalidates that peer's queued accepts, existing local streams and undelivered local data before returning. It cannot recall sent bytes, undo side effects or guarantee remote notification. Re-allowing a key does not resurrect streams. **Authorize each application operation separately.**

## Network and lifetime

A TLS DERP connection bootstraps discovery and carries encrypted WireGuard packets until a direct UDP route is authenticated. A stale direct route falls back to the relay. Each endpoint's `path(peer)` is a snapshot, not proof of delivery. Both endpoints need outbound access. Public relays can observe connection metadata, impose rate limits or be unavailable. The default map is [tailcat.dev/derpmap.json](https://tailcat.dev/derpmap.json); configure a trusted `derp_map_url` on both ends or supply a private region for controlled deployments.

On iOS, relay TLS uses the Mozilla roots bundled with `webpki-roots`. It does not read the iOS keychain, `SSL_CERT_FILE` or `SSL_CERT_DIR`. To use a private relay on iOS, verify its `sha256-raw:` certificate pin independently before trusting it. Update the dependency and rebuild the app to refresh the bundled roots. Other platforms use `rustls-native-certs`.

- `UdpMode::Auto` advertises interface and STUN candidates. `StunOnly` omits interface addresses but still probes peers. `Disabled` prevents UDP. Setting `http_proxy` to an HTTP CONNECT proxy address requires that proxy for map and relay requests and disables UDP. A refused DERP upgrade can fall back to WebSocket without bypassing the proxy.
- When all streams use the relay, the endpoint spaces out bursts of TCP packets to reduce relay queue drops. All peers on that endpoint share the limit, which can lower peak throughput on fast relays. If any stream has a direct route, the endpoint doesn't pace its traffic.
- Automatic probes of candidate addresses are rate-limited per identity (32 in a burst, replenished over three seconds). This budget does not cover explicit `disco_ping` calls or replies. Set `block_local_probes = true` on either configuration to refuse loopback and link-local peer destinations there. This includes IPv4-mapped IPv6 addresses. Private LAN and IPv6 unique-local addresses remain eligible. The default allows local discovery; use `UdpMode::Disabled` to require relay-only traffic.
- Call `network_changed().await` after a wake or route change. It invalidates old paths and schedules recovery without waiting for reconnection. Interrupted streams can fail; the recovery window defaults to 60 seconds and may be shortened. The library does not replay application requests.
- Drop a pending dial to cancel it. Dropping a listener releases its port without closing accepted streams. Use `shutdown` on a stream's writer to send EOF and keep reading. `drain_tcp` waits for all local TCP writers and previously queued relay writes within one timeout. It is not a delivery receipt; acknowledge delivery in your protocol.
- Await endpoint `close()` for termination and socket release. Drop alone signals cancellation. In either case the endpoint tries to reset open connections so the peer can free its slots. If the reset cannot reach the peer, the connection can remain there until it times out.
- Dropping the whole stream lets queued writes finish, but resets the connection after 60 seconds without outbound progress. Keep the stream open while waiting for a reply.
- Each endpoint has 32 stream slots. Pending connections, retained stream handles and unread data count toward this limit. Drop finished streams to release their slots. Check `status().await?.available_tcp_slots` for current capacity; `active_tcp_connections` excludes TIME-WAIT. Each listener queues up to 16 accepts. An incomplete inbound handshake holds its reservation for at most five seconds.
- Servers default to **eight slots per identity** across all listeners. `PeerStatus::tcp_streams` includes every slot still held by that identity. To let a trusted peer use the full endpoint, set `max_streams_per_peer: std::num::NonZeroUsize::new(32)` in `ServerConfig`. Raising the limit can let one peer fill a listener or the whole endpoint.
- A server tracks up to 1,024 registered identities. At capacity, it first replaces the oldest unverified registration. Otherwise it may replace a verified registration idle for at least three minutes. Open streams and retained handles are protected. Reclamation never changes who is allowed or revoked.

### TCP buffer size

Each stream defaults to 1 MiB for sending and 1 MiB for receiving. To reduce memory use, set `tcp_buffer_size` on `ClientConfig` before connecting or `ServerConfig` before starting. The two sides can choose independently.

```rust
use tailcat_rust::{ClientConfig, ServerConfig, TcpBufferSize};

fn configure(client: &mut ClientConfig, server: &mut ServerConfig) {
    client.tcp_buffer_size = TcpBufferSize::KiB256;
    server.tcp_buffer_size = TcpBufferSize::KiB128;
}
```

| Buffer size per direction | Maximum payload per stream | Maximum across 32 streams |
| --- | ---: | ---: |
| `MiB1` (default) | 3,200 KiB | 100 MiB |
| `KiB256` | 896 KiB | 28 MiB |
| `KiB128` | 512 KiB | 16 MiB |

These bounds include the application buffers and unread data retained during close. They are not process memory limits. Smaller buffers can reduce throughput on high-latency connections.

## Compatibility and measurements

The reference matrix checks Go ↔ Rust and same-language pairs with 2 MiB each way, including a response after EOF. Private DERP/STUN tests exercise TLS rejection, proxy policy, IPv4/IPv6 path changes, loss of a direct route and recovery. No arbitrary NAT, Internet relay availability or cloud-agent network policy is guaranteed.

The native transport tests passed on macOS, Linux and Windows. The mixed Go suite runs on Linux CI and was also run locally on macOS. Tests use private fixtures, not the public relay network.

`cargo bench --locked --bench transport` measures the current Rust client against a local Go server, both before dialing and with an open TCP stream. It no longer builds the historical `tailcat-rs` client.

The results below are a historical comparison from before configurable TCP buffers.

| Client → Go v0.8.0 | Idle CPU (% of one core) | Wakes/s | Payload cap/stream | Peak RSS (KiB) | Local shutdown (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| tailcat-rs b24e19b | 0.850 | 499.89 | 1 MiB | 22,928 | 0.001 (signal only) |
| tailcat-rust c70fdc0 | 0.043 | 8.67 | 256 KiB | 22,912 | 0.065 (joined) |
| Same, TCP stream held open | 0.046 | 8.75 | 256 KiB | 22,960 | 0.062 (joined) |

These trials ran on a Mac mini M4, arm64 macOS 27.2.1, in release mode, with a fresh process per trial, two seconds of warmup and 60 seconds idle. The first two trials measure a connected peer before TCP dial. The unmodified reference did not keep an idle stream usable for the full minute, so the open-stream trial is candidate-only. Each reported trial then verified 2,097,152 bytes each way via local DERP. Wakes count Tokio worker unparks, including I/O. Peak resident memory is process-wide. The reference signals cancellation without joining; those shutdown times are not equivalent.

Not included: an application-level datagram API, subnet routing, port-forwarding commands, SSH, browser clients, service discovery for applications, account management or operation-level permissions.

## Security

Use the [private reporting channel](https://github.com/rcanoff/tailcat-rust/security/advisories/new) for suspected vulnerabilities. See the [security policy](https://github.com/rcanoff/tailcat-rust/security/policy) for scope and what to include.

## License

BSD-3-Clause. For redistribution, include [LICENSE](https://github.com/rcanoff/tailcat-rust/blob/main/LICENSE), [third-party notices](https://github.com/rcanoff/tailcat-rust/blob/main/THIRD_PARTY_NOTICES.md) and [dependency licenses](https://github.com/rcanoff/tailcat-rust/blob/main/DEPENDENCY_LICENSES.txt). This project is not endorsed by Tailscale or by the authors of tailcat-rs.

The Swift package bundles those files and the [additional binding licenses](https://github.com/rcanoff/tailcat-rust/blob/main/ffi/BINDING_LICENSES.txt). Keep the resource bundle when distributing the app. The standalone XCFramework also includes the notices.

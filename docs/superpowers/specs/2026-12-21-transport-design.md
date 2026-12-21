# tailcat-rust: embedded TCP transport

Build an independent Rust library that lets two applications exchange authenticated TCP streams through NAT without a daemon, accounts, root, host route changes or an application-operated coordination service. ABridge is a consumer, not a dependency. No CLI, SSH, application UDP API, file sharing, HTTP server, MCP policy, browser runtime or Go linkage. Target macOS, Linux and Windows; Rust 2024, minimum Rust 1.91 (smoltcp 0.14), Tokio on the caller's runtime. ABridge currently declares 1.89; reconcile that separately before integration.

## Approaches and provenance

Extract the native transport from [spullara/tailcat-rs b24e19b](https://github.com/spullara/tailcat-rs/tree/b24e19b9624049c269e689edeacee4e871884d81). Depending on the whole crate pulls in unrelated services; rewriting working protocol code increases compatibility risk. Adapt protocol.rs, derp.rs, runtime.rs and only the TCP listener parts of runtime/datagram.rs. Preserve BSD-3-Clause notices, record source revisions and changes, inventory dependency licenses and ship required binary notices. No endorsement implied.

First prove the pinned Rust reference can exchange data with the pinned Go release using test-only peers. Record baseline failures rather than patching either reference. Resolve blocking incompatibilities explicitly before proceeding. Preserve the Rust module layout during extraction, repeat the same tests, then refactor separately. Go orchestrates local reference peers and fixtures; the shipping library and native tests do not require Go.

## Compatibility contract

[Unmodified Go Tailcat v0.8.0](https://github.com/tailscale/tailcat/tree/b9491c13c63925af4119aca70bd21b1691ff3d5b) is authoritative, not the Rust port's older 83921d7 test pin. Support classic tc addresses with distinct node and discovery keys, embedded region or region ID, random 32-byte PSK by default. Accept classic PSK-free peers only by explicit opt-in. Reject hybrid mode explicitly even without a PSK; no downgrade or invented wire extensions. No claim of full Go feature parity. Keep application invitations, identity storage and permission decisions outside the protocol. Stable addresses require preserving server keys, PSK and relay selection.

## Data flow and API

One endpoint task owns sockets, peer state, BoringTun and smoltcp. Resolve the map or supplied region, establish TLS DERP, exchange discovery messages, then carry WireGuard packets over DERP until authenticated UDP probes confirm a direct path. Keep the relay available. Support proxy and WebSocket fallback for restricted networks. Public relays are best-effort, rate-limited and see metadata; allow a custom map. Never assume a cloud agent permits outbound networking.

Expose Client, Server, Listener and Stream. Async connect/dial and listen/accept with bounded queues; Stream implements Tokio AsyncRead + AsyncWrite, supports half-close and carries authenticated peer identity. Dropping a pending dial cancels it. Closing a listener releases its port without killing accepted streams. Endpoint close awaits task termination and releases sockets; Drop signals cancellation. Report path and typed errors without secrets. Do not silently lose accepted connections on queue exhaustion: refuse excess work before admission. Bound pending and established streams together.

Server admission is deny-by-default; explicitly distinguish allow-any from an empty set. Expose live allow and revoke by authenticated public key. Before revoke returns, block new admission, invalidate pending accepts and active local streams, and discard that peer's undelivered local buffers. Other peers continue. The remote peer may notice only after a timeout; no guarantee covers bytes already sent, data already delivered or completed side effects. Applications still authorize each operation. Keep private keys, PSKs and complete addresses out of logs, errors and Debug. Verify relay TLS; insecure loopback fixtures are test-only.

## Reliability and release criteria

Refresh endpoints on network change and wake, invalidate stale paths, reconnect with bounded backoff and prefer the relay until direct connectivity is verified again. Preserve identity, never replay application requests. Surface terminal failures. Use readiness and protocol deadlines rather than a fixed idle poll. Measure idle wakeups and buffer usage before and after tuning.

Initial release budgets for an embedded endpoint, not measured results: default 32 pending plus established TCP streams combined, 256 KiB total application and TCP payload buffers per stream, 8 MiB aggregate stream buffers. Refuse excess work before allocating. Track whole-process peak resident memory separately. With one idle connected peer after warmup, average at most 1% of one CPU core and 10 timer wakeups per second over 60 seconds. Local close must complete within 2 seconds even during relay backoff. Measure on a dedicated host, not a shared CI runner. Changing a budget requires review.

Run deterministic local DERP/STUN tests with no public traffic, both Go/Rust directions and same-language controls. Prove actual path selection, payload integrity, half-close, concurrency, restart, refusal and revocation. Test real separate networks before claiming NAT traversal outside the lab. Run compatibility checks on relevant PRs, never patch the reference implementation. A passing discovery ping alone is not proof of TCP. Document unsupported modes, relay dependence and platform results before release. Run packaging and publication dry run in CI from a clean checkout of the committed candidate. Publishing requires maintainer authorization.

Parsing an invitation performs no network I/O. Use the configured map by default; require caller approval of embedded relay destinations before DNS or dialing. A network change should preserve streams where possible, but only endpoint recovery and fresh dials are guaranteed. Interrupted streams must resume or return an error within the configured recovery deadline.

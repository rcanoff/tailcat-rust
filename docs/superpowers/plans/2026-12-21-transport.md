# Tailcat TCP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver an embedded classic Tailcat TCP library without application services.

**Architecture:** Prove compatibility first. Extract the existing Rust transport intact before changing its behavior or API. A Tokio task owns peer state, relay and direct paths.

**Tech Stack:** Rust, Tokio, BoringTun, smoltcp, rustls. Go only for reference peers and test orchestration.

**Spec:** [Transport design](../specs/2026-12-21-transport-design.md) · [Shared workflow and commands](../../../AGENTS.md)

## Global Constraints

Rust 2024, minimum Rust 1.91; macOS, Linux and Windows. BSD-3-Clause with provenance. Pin unmodified Go v0.8.0 and Rust b24e19b to the full design revisions. No public relay CI traffic or custom cryptography. Each heading names the GitHub issue; follow document order. Include module registrations and lockfile updates in the owning task. Public Result<T> uses the crate's typed Error.

## Review Focus

- Unsupported hybrid addresses never downgrade (#3, #5).
- Unapproved embedded destinations cause no outbound activity (#5).
- Half-close preserves the response (#12, #4).
- Revocation wins against pending admission (#8).
- Wake never replays application writes (#9).

---

### #2 Establish crate, provenance and CI

- [ ] Create Cargo.toml, Cargo.lock, src/lib.rs, LICENSE, THIRD_PARTY_NOTICES.md, CONTRIBUTING.md, .github/workflows/ci.yml and interop/go/go.mod. Set Go 1.27.4 for the reference module. Keep interop outside the published crate.
- [ ] Check `cargo metadata --locked --no-deps --format-version 1` for one library and no binary; verify the Go pin with `go list -m github.com/tailscale/tailcat` inside interop/go. Run native CI on all three platforms plus `cargo +1.91.0 check --locked --lib` on Linux.

### #12 Prove reference interoperability before extraction

- [ ] In interop/go/tcp_test.go use RunDERPAndSTUN, context-bound subprocesses and a test-only interop/peer/Cargo.toml + src/main.rs adapter for the pinned Rust reference. Use its own compiler if needed. No production transport code. Keep relay-only tests deterministic by isolating direct UDP between peers while leaving local relay access intact.
- [ ] TestBaseline requires Go→Rust, Rust→Go, Go→Go and Rust→Rust classic transfers, exact 2 MiB each way and a response after request EOF. Record actual relay traffic, direct-path observations, revisions, idle cost and memory. Stop for review on a failed required pairing; never patch either reference or silently skip a case.

### #3 Capture identity and classic address fixtures

- [ ] In interop/go/address_test.go and interop/fixtures/ capture synthetic Go and Rust cases before production extraction. Include embedded and region-ID addresses, separate discovery keys, persistent identities, 32-byte PSKs, opt-in PSK-free addresses and hybrid with and without PSK.
- [ ] TestAddressFixtures compares cross-decoded classic fields, not CBOR order. Record expected rejection for unsupported forms separately from observed reference behavior. Use no real credentials.

### #4 Extract the native transport without redesign

- [ ] Preserve src/protocol.rs, src/derp.rs, src/runtime.rs and TCP listener plumbing in src/runtime/datagram.rs. Limit edits to mechanical dependency cuts, test separation, attribution and compilation. Exclude SSH, CLI, web and application datagram services. Keep the candidate unpublished.
- [ ] Point the test adapter at the candidate and repeat TestBaseline unchanged. Compare pairing outcomes, bytes and EOF with #12. Require no regressions before changing semantics. Review the extraction diff against the Rust pin.

### #5 Enforce identity, relay and TCP contracts

- [ ] In src/protocol.rs, src/derp.rs, src/runtime.rs and src/error.rs expose Identity::generate(), Identity::public_key(&self) -> PeerKey, Address::parse(&str) -> Result<Address> and Address::encode(&self) -> String. Add explicit secret import/export, PSK-free opt-in and embedded-destination approval before resolution. Support configured maps and bounded relay reconnect.
- [ ] `cargo test --locked --test address` in tests/address.rs checks #3 fixtures, restart stability, malformed or missing keys, no hybrid downgrade, and redacted errors/Debug. In interop/go/relay_test.go TestRelay verifies no DNS or dial before approval, invalid TLS refusal, relay restart, map selection and no data with a wrong PSK even after successful discovery.

### #6 Expose authenticated client, server and listener APIs

- [ ] Refactor src/lib.rs and src/runtime.rs into focused client, server, listener and stream modules. Async Client::connect(ClientConfig) → Client, Client::dial(u16) → Stream, Server::start(ServerConfig) → Server, Server::listen(u16) → Listener and Listener::accept() → Stream return Result. Server::address() returns Address. Stream implements Tokio AsyncRead + AsyncWrite and peer_key() → PeerKey.
- [ ] In tests/tcp.rs (`cargo test --locked --test tcp`) check deny-by-default versus explicit allow-any, identity, simultaneous streams, cancellation, full queues, listener drop, surviving accepted streams and port reuse. Switch the adapter to public APIs and repeat the matrix.

### #7 Verify direct UDP upgrade and relay fallback

- [ ] In src/runtime.rs and src/discovery.rs expose path(PeerKey) → Option<Path> on both endpoints. Confirm direct candidates by authenticated probes and expire stale ones. Keep DERP connected.
- [ ] TestPath in interop/go/path_test.go verifies payloads and path observations in both mixed directions on IPv4 and IPv6. Disable direct UDP, prove relayed payload delivery, restore UDP and prove direct recovery. A status flag alone is insufficient.

### #8 Authorize and revoke individual peers locally

- [ ] Implement async Server::allow(PeerKey) and Server::revoke(PeerKey) returning Result<()> in src/server.rs and src/runtime.rs. Serialize with admission. Track explicit denials in allow-any mode.
- [ ] `cargo test --locked --test admission` in tests/admission.rs races revoke with pending dials, queued accepts and buffered active streams. After return, local reads/writes fail, undelivered local bytes are discarded and reconnect fails until allowed again. A second peer continues. Do not require immediate remote notification.

### #9 Recover endpoints and close deterministically

- [ ] In src/client.rs, src/server.rs and src/runtime.rs implement async network_changed(&self) and close(self) returning Result<()>. Refresh interfaces, rebind, clear stale paths, retry with bounded backoff, cancel on drop and join on close.
- [ ] `cargo test --locked --test recovery` in tests/recovery.rs simulates wake, address change and same-key restart. Existing streams resume or error by the configured deadline, fresh dials succeed, no write replays. Close during backoff releases sockets within the design budget.

### #13 Support proxy and WebSocket relay fallback

- [ ] In src/derp.rs support configured proxies and retry through WebSocket on refused DERP HTTP upgrade. Retain relay destination approval and TLS validation on both paths.
- [ ] TestProxy in interop/go/proxy_test.go uses a local proxy that refuses ordinary upgrades. Require exact payload via WebSocket, no bypass of a required proxy, invalid certificate rejection and bounded cancellation. Keep ordinary relay tests green.

### #10 Bound memory and idle work

- [ ] In src/runtime.rs and src/stream.rs replace fixed idle polling with readiness and protocol timers. Reuse packet storage. In tests/limits.rs test 31, 32 and 33 combined pending/active streams: refuse excess before allocation and keep another peer progressing despite a stalled reader.
- [ ] Run `cargo test --locked --test limits` and `cargo bench --locked --bench transport` (benches/transport.rs, stable harness-free target). Compare #12 and candidate on the same dedicated host and workload. Record CPU, timer wakes, payload buffers, peak resident memory and shutdown latency. Require every design budget and exact byte delivery.

### #11 Document, validate and prepare first release

- [ ] Update README.md, CHANGELOG.md, THIRD_PARTY_NOTICES.md, Cargo.toml and examples/{client,server}.rs. Run `cargo test --locked --doc` and `cargo build --locked --examples`. Exercise examples across real networks; record path, bytes, clean exit and platform results. Document unsupported modes, relay dependence, key handling and local-only revocation guarantees.
- [ ] In .github/workflows/ci.yml use a fresh clean checkout of the committed candidate after native and mixed tests pass. Inspect `cargo package --list --locked` for required notices and absence of interop tooling. Require `cargo publish --dry-run --locked` without dirty-tree overrides. No upload or publication credentials.

# Tailcat TCP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver an embeddable client and server interoperable with classic Go Tailcat TCP.

**Architecture:** A Tokio task owns peer state, relay and direct paths. The library exposes bounded authenticated streams and live admission control.

**Tech Stack:** Rust, Tokio, BoringTun, smoltcp, rustls. Python and Go only for test orchestration and reference peers.

**Spec:** [Transport design](../specs/2026-12-21-transport-design.md)

## Global Constraints

- Rust 2024, minimum Rust 1.91; macOS, Linux and Windows. BSD-3-Clause with provenance.
- Classic Go v0.8.0 at the exact spec revision. No patched peers, public relay CI traffic, custom crypto, Go runtime dependency or app services.
- Execute in order, one reviewed PR per task. Add module declarations to src/lib.rs and needed dependencies to Cargo.toml and Cargo.lock with each slice. Result<T> means std::result::Result<T, Error> from task 2. Run the existing interop matrix on every transport PR as cases become available.

## Review Focus

- Hybrid without a PSK must not silently downgrade (2).
- Unapproved relay destinations cause no outbound activity (3).
- A half-closed caller can still read the entire response (4–5).
- Revocation wins against pending admission without affecting another peer (7).
- A wake or restart cannot silently replay application writes (8).

---

## File structure

Identity and address own wire data; region, DERP and discovery own paths. Runtime coordinates stack, stream and admission. Client, server and listener expose the public API. Tests live under tests/ or beside private state machines; interop/ is excluded from distribution.

### Task 1: Establish crate, provenance and CI

**Files:** `Cargo.toml`, `Cargo.lock`, `src/lib.rs`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `CONTRIBUTING.md`, `.github/workflows/ci.yml`, `interop/go/go.mod`

**Interface:** Library tailcat_rust only; pin Go v0.8.0 in a separate test module.

- [ ] Define acceptance case `transport_01`: Check Cargo metadata for one library and no binary; verify the Go module version.
- [ ] Run `cargo check --locked --lib && cargo metadata --locked --no-deps --format-version 1` before the change; record the missing behavior or absent artifact.
- [ ] Set edition, compiler floor, notices and contribution rules. Run locked native checks on three platforms and minimum compiler check on Linux.
- [ ] Run `cargo check --locked --lib && cargo metadata --locked --no-deps --format-version 1` again. Require exit 0 and evidence for each acceptance case, not just a successful build.
- [ ] Commit this slice and request independent review with the verification results.

### Task 2: Port identities and classic addresses

**Files:** `src/identity.rs`, `src/address.rs`, `src/error.rs`, `tests/address.rs`, `interop/go/address_test.go`

**Interface:** Identity::generate() -> Identity; Identity::public_key(&self) -> PeerKey; Address::parse(&str) -> Result<Address>; Address::encode(&self) -> String.

- [ ] Define acceptance case `transport_02`: Cross-decode Go and Rust fixtures for embedded and ID regions; reject malformed keys, missing discovery key and hybrid with or without PSK. Assert Debug never contains secrets.
- [ ] Run `cargo test --locked --test address && (cd interop/go && go test ./...)` before the change; record the missing behavior or absent artifact.
- [ ] Adapt protocol.rs with explicit secret import/export for persistent identities, typed errors and opt-in PSK-free parsing. Compare decoded fields, not CBOR order.
- [ ] Run `cargo test --locked --test address && (cd interop/go && go test ./...)` again. Require exit 0 and evidence for each acceptance case, not just a successful build.
- [ ] Commit this slice and request independent review with the verification results.

### Task 3: Establish DERP bootstrap and reconnect

**Files:** `src/derp.rs`, `src/region.rs`, `interop/go/relay_test.go`, `tests/support/mod.rs`

**Interface:** Address + Identity → async Relay::connect(&Identity, &Region) -> Result<Relay>.

- [ ] Define acceptance case `transport_03`: Local TLS relay delivers binary packets after relay restart; invalid certificates fail; map and embedded regions work without public calls. Unapproved embedded destinations trigger neither DNS nor dialing.
- [ ] Run `cargo test --locked --lib derp && (cd interop/go && go test ./...)` before the change; record the missing behavior or absent artifact.
- [ ] Extract DERP framing, map selection, custom map URL, bounded queues and capped backoff. Use Go RunDERPAndSTUN on loopback. Keep fixture certificates out of production trust.
- [ ] Run `cargo test --locked --lib derp && (cd interop/go && go test ./...)` again. Require exit 0 and evidence for each acceptance case, not just a successful build.
- [ ] Commit this slice and request independent review with the verification results.

### Task 4: Carry TCP over WireGuard and DERP

**Files:** `src/runtime.rs`, `src/stream.rs`, `src/stack.rs`, `src/runtime/tests.rs`

**Interface:** Relay → Stream: AsyncRead + AsyncWrite; Stream::peer_key(&self) -> PeerKey.

- [ ] Define acceptance case `transport_04`: Two local endpoints exchange exact 2 MiB in both directions, including a response after request EOF. Wrong PSK cannot carry data even if discovery succeeds.
- [ ] Run `cargo test --locked --lib runtime` before the change; record the missing behavior or absent artifact.
- [ ] Adapt BoringTun and smoltcp actor with bounded per-stream queues; support discovery and relay-only delivery. Propagate FIN independently.
- [ ] Run `cargo test --locked --lib runtime` again. Require exit 0 and evidence for each acceptance case, not just a successful build.
- [ ] Commit this slice and request independent review with the verification results.

### Task 5: Expose client and server and prove mixed interoperability

**Files:** `src/client.rs`, `src/server.rs`, `src/listener.rs`, `src/lib.rs`, `tests/tcp.rs`, `interop/go/tcp_test.go`, `interop/run.py`, `.github/workflows/ci.yml`

**Interface:** Client::connect(ClientConfig) -> Result<Client>; Client::dial(&self, u16) -> Result<Stream>; Server::start(ServerConfig) -> Result<Server>; Server::listen(&self, u16) -> Result<Listener>; Listener::accept(&mut self) -> Result<Stream> (all async). Server::address(&self) -> Address.

- [ ] Define acceptance case `transport_05`: Test concurrent streams, authenticated peer keys, cancellation, full queues, listener drop and port reuse. Require Go→Rust, Rust→Go, Go→Go and Rust→Rust forced-relay transfers with half-close.
- [ ] Run `cargo test --locked --test tcp && python3 interop/run.py --relay` before the change; record the missing behavior or absent artifact.
- [ ] Expose deny-by-default static admission and explicit allow-any. Build test-only peers using public APIs; enforce deadlines, named results, cleanup and CI on relevant PRs.
- [ ] Run `cargo test --locked --test tcp && python3 interop/run.py --relay` again. Require exit 0 and evidence for each acceptance case, not just a successful build.
- [ ] Commit this slice and request independent review with the verification results.

### Task 6: Upgrade to direct UDP and fall back

**Files:** `src/discovery.rs`, `src/runtime.rs`, `tests/path.rs`, `interop/run.py`

**Interface:** Endpoint status: path(&self, PeerKey) -> Option<Path> with Direct or Relay.

- [ ] Define acceptance case `transport_06`: Prove payload delivery over direct UDP in both mixed directions, then disable UDP and verify relay delivery and subsequent direct recovery.
- [ ] Run `cargo test --locked --test path && python3 interop/run.py --direct --fallback` before the change; record the missing behavior or absent artifact.
- [ ] Adapt STUN and discovery probes. Promote only confirmed paths; expire stale candidates. Exercise IPv4 and IPv6 and keep DERP available.
- [ ] Run `cargo test --locked --test path && python3 interop/run.py --direct --fallback` again. Require exit 0 and evidence for each acceptance case, not just a successful build.
- [ ] Commit this slice and request independent review with the verification results.

### Task 7: Authorize and revoke individual peers

**Files:** `src/admission.rs`, `src/server.rs`, `src/runtime.rs`, `tests/admission.rs`

**Interface:** Async Server::allow(&self, PeerKey) -> Result<()> and Server::revoke(&self, PeerKey) -> Result<()>.

- [ ] Define acceptance case `transport_07`: Empty policy refuses all; allow two clients, revoke one during a pending dial and an active stream. Assert rejection on reconnect, including in allow-any mode, and uninterrupted traffic for the other.
- [ ] Run `cargo test --locked --test admission && python3 interop/run.py --relay` before the change; record the missing behavior or absent artifact.
- [ ] Serialize policy changes with admission. Retain explicit denials in allow-any mode. Remove queued accepts and terminate peer streams before acknowledging revoke.
- [ ] Run `cargo test --locked --test admission && python3 interop/run.py --relay` again. Require exit 0 and evidence for each acceptance case, not just a successful build.
- [ ] Commit this slice and request independent review with the verification results.

### Task 8: Recover from network changes and close deterministically

**Files:** `src/runtime.rs`, `src/derp.rs`, `src/client.rs`, `src/server.rs`, `tests/recovery.rs`

**Interface:** Both endpoints: async network_changed(&self) -> Result<()> and async close(self) -> Result<()>.

- [ ] Define acceptance case `transport_08`: Simulate wake, address change, same-key restart and HTTP upgrade refusal behind a proxy. Verify recovery, no application replay, cancellation during backoff and immediate resource reuse after close. Existing streams resume or error by the configured deadline; fresh dials succeed.
- [ ] Run `cargo test --locked --test recovery && python3 interop/run.py --relay --direct --fallback` before the change; record the missing behavior or absent artifact.
- [ ] Rebind sockets, refresh interfaces, clear stale paths, retry via WebSocket through configured proxies. Join tasks on close and cancel on drop.
- [ ] Run `cargo test --locked --test recovery && python3 interop/run.py --relay --direct --fallback` again. Require exit 0 and evidence for each acceptance case, not just a successful build.
- [ ] Commit this slice and request independent review with the verification results.

### Task 9: Bound memory and idle work

**Files:** `src/runtime.rs`, `src/stream.rs`, `tests/limits.rs`, `benches/transport.rs`

**Interface:** Retain public API; count pending and active streams against the same budget.

- [ ] Define acceptance case `transport_09`: With a stalled reader and saturated budget, verify bounded allocation, refusal of excess streams and progress for another established peer. Record baseline idle ticks and peak buffers.
- [ ] Run `cargo test --locked --test limits && cargo bench --locked --bench transport` before the change; record the missing behavior or absent artifact.
- [ ] Replace fixed polling with readiness and timers; reuse packet storage. Compare same workload before and after; require fewer idle wakeups and no increase in peak buffers or lost bytes.
- [ ] Run `cargo test --locked --test limits && cargo bench --locked --bench transport` again. Require exit 0 and evidence for each acceptance case, not just a successful build.
- [ ] Commit this slice and request independent review with the verification results.

### Task 10: Document, validate and prepare first release

**Files:** `README.md`, `examples/client.rs`, `examples/server.rs`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`, `Cargo.toml`

**Interface:** Use only public Client, Server, Listener and Stream APIs.

- [ ] Define acceptance case `transport_10`: Compile examples and run them on separate networks. Record platform, direct or relayed path, exact payload and clean exit. Verify packaged files and no runtime Go dependency.
- [ ] Run `cargo test --locked --doc && cargo build --locked --examples && python3 interop/run.py --relay --direct --fallback && cargo publish --dry-run --locked` before the change; record the missing behavior or absent artifact.
- [ ] Document scope, key handling, revocation limits, unsupported modes, relay terms and measured results. Review licenses and stage a dry run only.
- [ ] Run `cargo test --locked --doc && cargo build --locked --examples && python3 interop/run.py --relay --direct --fallback && cargo publish --dry-run --locked` again. Require exit 0 and evidence for each acceptance case, not just a successful build.
- [ ] Commit this slice and request independent review with the verification results.

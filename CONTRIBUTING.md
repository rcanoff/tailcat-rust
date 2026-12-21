# Contributing to tailcat-rust

Pick an open child of [the transport epic](https://github.com/rcanoff/tailcat-rust/issues/1). Follow its prerequisites and acceptance criteria. Prove compatibility against the pinned reference before changing the transport.

## Local checks

Use stable Rust with rustfmt and Clippy. The minimum supported compiler is Rust 1.91. Run from the repository root:

```sh
cargo +stable fmt --all -- --check
cargo +stable clippy --locked --all-targets -- -D warnings
cargo +stable test --locked
cargo +1.91.0 check --locked --lib
```

Only reference checks require Go (1.27.4 or newer). From `interop/go`, `go list -m github.com/tailscale/tailcat` must report `github.com/tailscale/tailcat v0.8.0`. Keep test peers outside the crate. Never use public relays for CI or put live addresses or credentials in fixtures.

Run the loopback compatibility matrix on macOS or Linux with `cd interop/go && go test -count=1 -timeout 5m -v ./...`. Prebuild the test-only peer with `cargo +stable build --locked --target-dir target/interop --manifest-path interop/peer/Cargo.toml` from the root on a cold machine. Rust and Go run in separate processes; the harness filters endpoint advertisements and counts relayed data frames. The short idle sample reports runtime parks, not OS timer interrupts.

## Relay throughput

From `interop/go`, run the pinned Go reference and the release Rust peer on a private DERP relay:

```sh
go test -run '^$' -bench '^BenchmarkRelayThroughput$' -benchtime=1x -count=1 -timeout 10m .
```

Each `ClientToServer` pair runs with zero and 175 ms added round-trip delay. Use `-count=3` for independent connections or append `/rtt=0s` inside the benchmark filter for loopback only. The relay delays frames in flight, not one at a time. This models propagation, not Internet loss or bandwidth.

After one warm-up, the client reports median RTT for nine 32-byte echoes. Echo Mbps counts both directions of three sequential 128 KiB echoes. Upload and download Mbps count 512 KiB in one direction, including a one-byte acknowledgment or request in elapsed time. Each peer verifies every payload. Connection setup and teardown are excluded.

## Pull requests

Start from `main` and submit one issue per branch (`feat/<issue>-<topic>`). Link the issue, explain the behavior, include focused regression coverage and report checks and untested platforms. Get an independent review before merging. Discuss protocol, dependency or compiler-floor changes before implementing them.

For adapted code, record its source revision, original paths, changes and license in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Preserve upstream notices and include redistribution requirements for new dependencies.

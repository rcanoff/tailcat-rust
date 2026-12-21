# Contributing to tailcat-rust

Pick an open child of [the transport epic](https://github.com/rcanoff/tailcat-rust/issues/1). Follow the [implementation plan](docs/superpowers/plans/2026-12-21-transport.md) for scope and order; older issue numbers and descriptions may not reflect the compatibility-first sequence. See the [design](docs/superpowers/specs/2026-12-21-transport-design.md) for the wire contract and release criteria.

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

## Pull requests

Start from `main` and submit one issue per branch (`feat/<issue>-<topic>`). Link the issue, explain the behavior, include focused regression coverage and report checks and untested platforms. Get an independent review before merging. Discuss protocol, dependency or compiler-floor changes before implementing them.

For adapted code, record its source revision, original paths, changes and license in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Preserve upstream notices and include redistribution requirements for new dependencies.

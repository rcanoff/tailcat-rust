# Contributing to tailcat-rust

Report suspected vulnerabilities [privately](SECURITY.md), not in a public issue or pull request.

Pick an open child of [the transport epic](https://github.com/rcanoff/tailcat-rust/issues/1). Follow its prerequisites and acceptance criteria. Prove compatibility against the pinned reference before changing the transport.

## Local checks

Use rustup: the checkout selects Rust 1.100.1, the library's minimum supported version, with rustfmt and Clippy. From the repository root on macOS or Linux with `jq` installed:

```sh
cargo install --locked just@1.54.0 cargo-deny@0.22.3
just check
```

`just check` runs the same native, dependency, package and reference checks as CI. It inspects local edits; `just package` requires a clean checkout. Only CI runs the release dry run. On Windows `just check` runs the native checks; the private process probes need Unix. Run a single group with `just native`, `just policy`, `just package` or `just reference`. The library forbids unsafe code, requires public documentation and rejects leftover debugging macros, `todo!` and `unimplemented!`. Clippy and rustdoc warnings fail CI.

### Apple client

For app integration, follow the [iOS and macOS guide](docs/ios.md). To change the SDK, use macOS with Xcode, Swift 6, CMake and Go 1.27.4 or newer. Run `rustup target add` **inside this checkout** so the targets install for the pinned compiler, not your default toolchain. On macOS, `just check` includes `just apple-check`.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin
just apple-check
```

The check builds all five slices from `ffi/` and the Rust library in this checkout. The `smoke` profile skips release optimization. A temporary package substitutes that local XCFramework for the release asset, compiles the guide examples, runs the Swift tests, builds for iOS and the simulator and transfers data in both directions with two private Go peers. No signing key or public relay is needed. `swift test` at a published tag exercises the uploaded binary instead.

On an Apple Silicon Mac with a booted iOS Simulator and the `aarch64-apple-ios-sim` Rust target, check relay trust without a filesystem CA bundle:

```sh
SIMCTL_CHILD_SSL_CERT_FILE=/dev/null SIMCTL_CHILD_SSL_CERT_DIR=/nonexistent \
  CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUNNER="xcrun simctl spawn booted" \
  cargo test --locked --target aarch64-apple-ios-sim --lib ios_relay_verifier
```

### Reference and dependency checks

The reference checks and transport benchmarks require Go 1.27.4 or newer. `just reference` verifies Tailcat v0.8.0, checks both private Rust programs and runs the loopback matrix. Rust and Go run in separate processes; the harness filters endpoint advertisements and counts relayed data frames. Never use public relays for CI or put live addresses or credentials in fixtures.

`just policy` checks the locked library, private tools and Apple bindings against `deny.toml`. It compares library dependency names, versions and license expressions on all three supported targets with `DEPENDENCY_LICENSES.txt`. The five Apple slices must also account for each extra dependency in `ffi/BINDING_LICENSES.txt`. Update inventories and license texts together. Review new sources, license exceptions and advisory changes explicitly; do not suppress a finding to make CI pass.

Use stable Rust for builds. The locked `curve25519-dalek` 4.1.3 is outside the affected configuration of [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) on stable. The exception in `deny.toml` is limited to the existing upstream dependents and expires on 2027-02-27. Recheck upstream fixes before that date.

## Idle cost and shutdown

Run `cargo bench --locked --bench transport` on a quiet macOS or Linux host. The benchmark measures a fresh Rust client against a local Go server twice: once before dialing and once with a TCP stream open. Each run samples 60 seconds of idle time, verifies a transfer in both directions, and waits for shutdown to finish.

Compare revisions on the same host with the same settings. Each run must stay at or below 1% of one CPU core, 10 Tokio worker wake-ups per second and 2 seconds for shutdown. Wake-ups count runtime unparks, not OS timer interrupts.

## Relay throughput

From `interop/go`, run the pinned Go reference and the release Rust peer on a private DERP relay:

```sh
go test -run '^$' -bench '^BenchmarkRelayThroughput$' -benchtime=1x -count=1 -timeout 10m .
```

Each `ClientToServer` pair runs with zero and 175 ms added round-trip delay. Use `-count=3` for independent connections or append `/rtt=0s` inside the benchmark filter for loopback only. The relay delays frames in flight, not one at a time. This models propagation, not Internet loss or bandwidth.

After one warm-up, the client reports median RTT for nine 32-byte echoes. Echo Mbps counts both directions of three sequential 128 KiB echoes. Upload and download Mbps count 512 KiB in one direction, including a one-byte acknowledgment or request in elapsed time. Each peer verifies every payload. Connection setup and teardown are excluded.

For sustained transfers use `BenchmarkRelaySustained`: the same sequence with 8 MiB each way for upload and download. Set `TAILCAT_TCP_BUFFER_KIB` to `128`, `256` or `1024` (default) for either benchmark or the memory probe. It configures both Rust endpoints at runtime; Go settings never change.

```sh
TAILCAT_TCP_BUFFER_KIB=256 go test -run '^$' -bench '^BenchmarkRelaySustained$' -benchtime=1x -timeout 15m .
TAILCAT_TCP_BUFFER_KIB=1024 go test -run '^$' -bench '^BenchmarkStreamMemory$' -benchtime=1x -timeout 3m .
```

The memory probe starts two fresh release Rust processes over the private relay. It holds 32 streams open and queues twice the selected buffer size per stream in each direction without reading. Each process reports its peak RSS in KiB before opening streams and again with every slot occupied. Only after both samples does it read, verify the bytes and check EOF. These are process high-water marks, not a per-stream allocation or an upper bound. The idle probe's configured payload cap is calculated separately; it is not a memory measurement.

## Pull requests

Start from `main` and submit one issue per branch (`feat/<issue>-<topic>`). Link the issue, explain the behavior, include focused regression coverage and report checks and untested platforms. Get an independent review before merging. Discuss protocol, dependency or compiler-floor changes before implementing them.

For adapted code, record its source revision, original paths, changes and license in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Preserve upstream notices and include redistribution requirements for new dependencies.

## Publishing

The crate and Swift package share a stable `vX.Y.Z` tag. Keep the `crates-io` GitHub environment restricted to release tags. The Trusted Publisher is `rcanoff/tailcat-rust`, workflow `release.yml`, environment `crates-io`. Neither a registry token nor an Apple private key belongs in the repository.

1. In the release PR, update `Cargo.toml`, `ffi/Cargo.toml` and `CHANGELOG.md`. Run `cargo update -w --manifest-path <manifest>` for the root, `ffi`, `interop/peer`, `interop/bench` and `node` workspaces. In `node/Cargo.lock` only the `tailcat-rust` entry changes for a version bump. Leave the private Node package version alone. Check each graph with `cargo tree --locked --manifest-path <manifest>`.
2. On the signing Mac, run `TAILCAT_SIGNING_IDENTITY="<Apple Distribution certificate fingerprint>" just apple-prepare`. It builds the optimized XCFramework, signs and timestamps it, updates `Package.swift` with the tag and ZIP checksum and tests the extracted archive. Commit the manifest, not the binary. Keep `CTailcat.xcframework.zip` and `CTailcat.xcframework.zip.sha256` in `dist/vX.Y.Z/` through publication, outside Cargo's disposable `target/`. Signing again or repacking changes the checksum. If native inputs change, prepare again and update the PR before tagging.
3. After review, merge and wait for CI on `main`. On the signing Mac, check out clean, up-to-date `main` and run `just release`. It checks the exact signed archive against the merged sources and manifest before publishing it and its checksum together on GitHub. Never replace an asset or move a published tag.
4. Watch the publish workflow. It verifies the public archive and runs Swift tests against the download before publishing the Rust crate through Trusted Publishing. A tag push alone does not publish the crate.

# Working on tailcat-rust

Read the [design](docs/superpowers/specs/2026-12-21-transport-design.md), [plan](docs/superpowers/plans/2026-12-21-transport.md) and assigned child of [epic #1](https://github.com/rcanoff/tailcat-rust/issues/1). These describe planned behavior, not proof it works. The design owns guarantees, the plan owns task contracts and acceptance tests, GitHub tracks prerequisites and progress, and this file owns workflow. Follow dependency order, not issue numbers.

## Boundaries

- One Rust 2024 library, Rust 1.91 minimum. No public binary, Go runtime, CLI dependencies, app permission model or MCP integration. Keep test peers outside the package.
- Treat the pinned Go release as the wire contract. Reuse attributed Rust transport code selectively, not the entire application. Record source, revision, modifications and required notices with every import. Discuss dependency, compiler-floor or compatibility changes before introducing them.
- Carry authenticated identity on each stream. Deny by default. Enforce revocation locally; never promise remote notification. Use established crypto implementations. Never log keys, addresses containing secrets, credentials or application payloads. Validate untrusted data before side effects. Keep test trust overrides out of release builds.
- Use the caller's Tokio runtime, bounded channels and buffers, cancellation-aware operations and explicit deadlines. No blocking filesystem work on runtime workers, busy polling, unbounded retries or application replay. Return typed errors for invalid input and transport failures.

## Evidence for review

1. Check the prerequisite merged. Branch `feat/<issue>-<topic>` from main. Limit work to one assigned issue per PR.
2. Write the task's acceptance test, run it and record the expected failure. For baseline or measurement work, record the starting result instead. Make the smallest change and rerun. Do not mix extraction with refactoring.
3. CI runs `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked` and the applicable plan checks. From the baseline onward run `(cd interop/go && go test -count=1 -timeout 5m ./...)` on transport PRs. Go owns fixture and subprocess lifetimes. Use loopback only, no public relays. Fail on missing cases, not just process errors.
4. Record revisions, actual data paths, results, skipped platforms and resource measurements for hot paths. Update design and examples with approved changes. Commit the slice and request independent review. Release dry runs belong in clean CI after commit. Never publish or merge without authorization.

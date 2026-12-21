# Working on tailcat-rust

Read the [design](docs/superpowers/specs/2026-12-21-transport-design.md), [plan](docs/superpowers/plans/2026-12-21-transport.md) and assigned child of [epic #1](https://github.com/rcanoff/tailcat-rust/issues/1). These describe planned behavior, not proof it works. Stop at the assigned issue. Check its prerequisite has merged. Use `feat/<issue>-<topic>` from main, one issue per PR, independent review before merge. Never publish or merge without authorization.

## Boundaries

- One Rust 2024 library, Rust 1.91 minimum. No public binary, Go runtime, CLI dependencies, app permission model or MCP integration. Keep test peers outside the package.
- Treat the pinned Go release as the wire contract. Reuse attributed Rust transport code selectively, not the entire application. Record source, revision, modifications and required notices with every import. Discuss dependency, compiler-floor or compatibility changes before introducing them.
- Keep authenticated identity attached to each stream. Deny by default; enforce revocation in the owning task. Use established crypto implementations. Never log keys, addresses containing secrets, credentials or application payloads. Validate untrusted data before side effects. Keep test trust overrides out of release builds.
- Use the caller's Tokio runtime, bounded channels and buffers, cancellation-aware operations and explicit deadlines. No blocking filesystem work on runtime workers, busy polling, unbounded retries or application replay. Return typed errors for invalid input and transport failures.

## Evidence for review

Write a focused failing test, implement the smallest change and rerun it. Record the task's acceptance command and result. Once the crate exists, CI must run `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked` and the plan's applicable interoperability cases. Use loopback fixtures, never public relays in CI. Require both peer directions and actual byte transfer; distinguish observed paths from inferred ones. Report skipped platforms and unverified behavior. Include resource measurements when changing hot paths. Update the design and examples with approved contract changes.

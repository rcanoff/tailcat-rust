# Working on tailcat-rust

Read the assigned child of [epic #1](https://github.com/rcanoff/tailcat-rust/issues/1) and its prerequisites. Follow dependency order, not issue numbers. Treat planned behavior as a target, not proof it works.

## Boundaries

- Publish one Rust 2024 library to crates.io. Keep the minimum Rust version aligned with the pinned toolchain (1.100.1). No executable, Go runtime, CLI dependencies, app permission model or MCP integration. Keep test peers outside the package.
- For iOS or macOS app integration, follow [docs/ios.md](docs/ios.md). For SDK or distribution changes, read `ffi/AGENTS.md` and `apple/AGENTS.md`. Keep the private static library, Swift sources and app guide out of the crate.
- Rust, Swift and npm have separate versions, tags and release notes. Bump only the product being released and follow [Publishing](CONTRIBUTING.md#publishing). Merging releases nothing. Never create a release tag by hand. npm publishing stays off until the owner explicitly approves the first release.
- Treat the pinned Go release as the wire contract. Reuse attributed Rust transport code selectively, not the entire application. Record source, revision, modifications and required notices with every import. Discuss dependency, compiler-floor or compatibility changes before introducing them.
- Carry authenticated identity on each stream. Deny by default. Enforce revocation locally; never promise remote notification. Use established crypto implementations. Never log keys, addresses containing secrets, credentials or application payloads. Validate untrusted data before side effects. Keep test trust overrides out of release builds.
- Use the caller's Tokio runtime, bounded channels and buffers, cancellation-aware operations and explicit deadlines. No blocking filesystem work on runtime workers, busy polling, unbounded retries or application replay. Return typed errors for invalid input and transport failures.

## Evidence for review

1. Check the prerequisite merged. Branch `feat/<issue>-<topic>` from main. Limit work to one assigned issue per PR.
2. Write the task's acceptance test, run it and record the expected failure. For baseline or measurement work, record the starting result instead. Make the smallest change and rerun. Do not mix extraction with refactoring.
3. CI runs `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked` and the assigned acceptance checks. From the baseline onward run `(cd interop/go && go test -count=1 -timeout 5m ./...)` on transport PRs. Go owns fixture and subprocess lifetimes. Use loopback only, no public relays. Fail on missing cases, not just process errors.
4. Record revisions, actual data paths, results, skipped platforms and resource measurements for hot paths. Update public documentation and examples with approved changes. Commit the slice and request independent review. Release dry runs belong in clean CI after commit. Never publish or merge without authorization.

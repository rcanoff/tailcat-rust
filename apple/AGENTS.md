# Apple client

- Check product and platform claims against `Package.swift`, Swift examples against `apple/Sources/Tailcat`, and limits and cleanup against `ffi/src/{session,forward}.rs`. Keep [the app guide](../docs/ios.md) in sync.
- Keep CTailcat private. When changing native ownership, check that a cancellation handler racing the worker cannot free its token and that the listener stops before its session is released.
- Poll Rust discovery on a Tokio worker, not on the smaller Swift dispatch stack. Test the unoptimized bridge as well as the signed archive. Release files in `dist/` must survive cleanup of Cargo's `target/`.
- Keep relay map selection separate from invitation parsing. Only the host app supplies trust settings and network path events.
- Treat loopback as accessible to other local processes. Examples must authenticate the service end to end.
- Keep Swift unit tests offline. Generate identities in memory and keep secrets out of assertion diagnostics. For checkout validation, follow [Apple client](../CONTRIBUTING.md#apple-client) and run `just apple-check` with the private Go fixture. Plain `swift test` resolves the release binary, not local Rust changes.
- For [publishing](../CONTRIBUTING.md#swift), take the version from `ffi/Cargo.toml` and sign before tagging. Use the owner-approved `swift-signing` environment on `main` or a local signing Mac. Never put the key in repository secrets, source, artifacts or logs. Prepare again if any file in `apple/inputs.sh` changes. Publish only the exact ZIP pinned in the merged manifest, with separate approval from `rcanoff` or `felipefdl`.

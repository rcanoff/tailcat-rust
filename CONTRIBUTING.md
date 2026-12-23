# Contributing to tailcat-rust

Report suspected vulnerabilities [privately](SECURITY.md), not in a public issue or pull request.

Pick an open child of [the transport epic](https://github.com/rcanoff/tailcat-rust/issues/1). Follow its prerequisites and acceptance criteria. Prove compatibility against the pinned reference before changing the transport.

## Local checks

Use rustup: the checkout selects Rust 1.100.1, the library's minimum supported version, with rustfmt and Clippy. From the repository root on macOS or Linux with `jq` installed:

```sh
cargo install --locked just@1.54.0 cargo-deny@0.22.3
just check
```

`just check` runs the same native, dependency, package and reference checks as CI. It does not cover [`node/`](#nodejs-and-bun-package). It inspects local edits; `just package` requires a clean checkout. Only CI runs the release dry run. On Windows `just check` runs the native checks; the private process probes need Unix. Run a single group with `just native`, `just policy`, `just package` or `just reference`. The library forbids unsafe code, requires public documentation and rejects leftover debugging macros, `todo!` and `unimplemented!`. Clippy and rustdoc warnings fail CI.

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

## Node.js and Bun package

`node/` is a private Cargo workspace with its own lockfile. It builds the `tailcat-napi` package from the library in this checkout. Install Node.js 22.14.0, Bun 1.4.2 and Go 1.27.4 or newer, then run the source checks from `node/`:

```sh
npm ci --ignore-scripts
npm run licenses
cargo deny --locked --config ../deny.toml check advisories licenses sources
npm run build
npm test
npm run typecheck
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

Run the stream tests against the release build, as CI does. `npm run interop` tests both runtimes against Go in both directions over a private relay.

```sh
npm run pack:ci
npm run interop
TAILCAT_TEST_GO=1 npm run test:install
```

`pack:ci` writes the root package and your platform's add-on to `artifacts/`. `test:install` installs them into new npm and Bun projects from a loopback registry, then checks ESM, CommonJS and strict types. Omit `TAILCAT_TEST_GO=1` to skip the Go peers and the README example.

CI builds, installs and loads the packages on all five platforms, then checks the complete set of six. Only Linux x64 also runs the Go tests. The Linux packages are built in an Ubuntu 22.04 container, which makes glibc 2.35 the minimum. A Node failure also fails the required `release` check. To repeat the final checks, check out the commit that a finished run built and run this from `node/`:

```sh
(
  set -eu
  packages=$(mktemp -d)
  gh run download RUN_ID -R rcanoff/tailcat-rust --pattern 'npm-*' --dir "$packages"
  node scripts/verify.mjs "$packages"
  node test/artifacts.mjs "$packages"
  node test/release.mjs "$packages"
)
```

The checks need no registry account and publish nothing.

`npm run bench` makes a release build and measures one stream to a Go server for each runtime, over a private loopback relay. It checks 2 MiB each way and reports transfer time, CPU time during one idle second, resident memory, shutdown time and relayed bytes. A single short sample is not a comparison between runtimes or an estimate of Internet speed.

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

## Release preview

With Node.js 22.14 or newer, check which products changed since their own last release:

```sh
git fetch --tags origin
just release-plan
```

Use a full clone, not a shallow one. The preview compares the committed `HEAD`, reads crates.io and npm without an account, and changes nothing. It exits with an error if it cannot check a product.

**This is only a preview of independent releases.** The publish workflow does not support the `rust-v` and `npm-v` tags it suggests yet, so do not create them. Until it does, keep releasing with the shared tag described under [Publishing](#publishing).

## Publishing

The crate and Swift package share a stable `vX.Y.Z` tag. Keep the `crates-io` GitHub environment restricted to release tags. The Trusted Publisher is `rcanoff/tailcat-rust`, workflow `release.yml`, environment `crates-io`. Neither a registry token nor an Apple private key belongs in the repository.

1. In the release PR, update `Cargo.toml`, `ffi/Cargo.toml` and `CHANGELOG.md`. Run `cargo update -w --manifest-path <manifest>` for the root, `ffi`, `interop/peer`, `interop/bench` and `node` workspaces. In `node/Cargo.lock` only the `tailcat-rust` entry changes for a version bump. Leave `version` and `releaseVersion` in `node/package.json` alone. Check each graph with `cargo tree --locked --manifest-path <manifest>`.
2. On the signing Mac, run `TAILCAT_SIGNING_IDENTITY="<Apple Distribution certificate fingerprint>" just apple-prepare`. It builds the optimized XCFramework, signs and timestamps it, updates `Package.swift` with the tag and ZIP checksum and tests the extracted archive. Commit the manifest, not the binary. Keep `CTailcat.xcframework.zip` and `CTailcat.xcframework.zip.sha256` in `dist/vX.Y.Z/` through publication, outside Cargo's disposable `target/`. Signing again or repacking changes the checksum. If native inputs change, prepare again and update the PR before tagging.
3. After review, merge and wait for CI on `main`. On the signing Mac, check out clean, up-to-date `main` and run `just release`. It checks the exact signed archive against the merged sources and manifest before publishing it and its checksum together on GitHub. Never replace an asset or move a published tag.
4. Watch the publish workflow. It verifies the public archive and runs Swift tests against the download before publishing the Rust crate through Trusted Publishing. A tag push alone does not publish the crate.

### npm

npm publishing is off, and nothing has been published. Do not publish, reserve a name, configure trust or set the variable below without the owner's explicit release approval. `npm stage` is not a private dry run: it creates a public placeholder.

The npm packages take their version from `releaseVersion` in `node/package.json`, not from the crate; the private `version` stays at `0.0.0`. Keep npm publishing off for now: the workflow still expects one shared release tag. The same GitHub release publishes them, but only if the repository variable `TAILCAT_NPM_PACKAGE` is `tailcat-napi` and the version is 0.3.0 or later. While the variable is unset, the npm jobs are skipped and the crate publishes as usual. `npm-verify` finds the successful `main` CI run for the release commit and checks its six packages. `npm-publish` then waits for approval in the protected `npm` environment and uploads those same files, never a rebuild. It publishes the platform packages first and `tailcat-napi` last.

**Never re-run all jobs of a `main` CI run, even if it failed.** Jobs that already uploaded packages would upload them again, and duplicates make `npm-verify` fail. Use `gh run rerun RUN_ID --failed`, which keeps the packages of the jobs that passed.

#### First npm release

npm can only trust a workflow for a package that already exists, so the owner uploads the first version by hand. In the release PR, remove the "Not released yet" note from `node/README.md`, which ships in the package. Keep the variable unset and publish a stable release, 0.3.0 or later, with the [shared release steps](#publishing).

**Verify.** In a clean checkout of the release tag, run this from the repository root with the real tag. It stops unless the checkout matches the tag on GitHub, exactly one `main` CI run succeeded for that commit, that run has one unexpired artifact for each platform, and all six packages are valid:

```sh
(
  set -eu
  tag=vX.Y.Z
  sha=$(gh api "repos/rcanoff/tailcat-rust/commits/tags/$tag" --jq .sha)
  test "$(git rev-parse HEAD)" = "$sha"
  test -z "$(git status --porcelain)"
  run=$(gh run list -R rcanoff/tailcat-rust --workflow ci.yml --branch main --event push \
    --commit "$sha" --status success --json databaseId \
    --jq 'if length == 1 then .[0].databaseId else error("expected one successful main CI run") end')
  # With duplicates, `gh run download` would silently pick one.
  gh api "repos/rcanoff/tailcat-rust/actions/runs/$run/artifacts?per_page=100" --jq '
    if .total_count == (.artifacts | length)
      and ([.artifacts[] | select(.name | startswith("npm-"))]
        | length == 5 and (map(.name) | unique | length) == 5 and all(.expired | not))
      then empty else error("expected five unexpired npm packages without duplicates") end'
  packages=$(mktemp -d)
  gh run download "$run" -R rcanoff/tailcat-rust --pattern 'npm-*' --dir "$packages"
  node node/scripts/verify.mjs "$packages"
  echo "Verified: $packages"
)
```

**Upload.** Continue only if the last line says `Verified:`. Keep that directory until the release is complete. Give every npm command below, including login and logout, `--registry=https://registry.npmjs.org/ --@rcanoff:registry=https://registry.npmjs.org/`.

1. Run `npm login`, then check the account with `npm whoami`.
2. Take the packages one at a time, in the order that `verify.mjs` printed, with the root package last. Type the full path of each archive in its `npm-PLATFORM` directory; the root is in `npm-linux-x64-gnu`. Run `npm publish ARCHIVE --access=public --ignore-scripts`.
3. Before the next package, run `npm view NAME@VERSION dist.integrity` and compare the result with the value that `verify.mjs` printed. A new version can take a few minutes to appear; wait, do not upload it again. If the value differs, stop.
4. Run `npm logout`, **even if an earlier step failed**.

To resume after a failure, start with step 1 and the same directory. Check the integrity of what is already published and upload only what is missing.

**Test the public packages** before you turn on automation:

- On each of the five platforms, install the exact version from the public registry into one empty project with npm and another with Bun. Load each with `import` and `require` on both Node.js and Bun. Run `npm audit signatures` in the npm project.
- On macOS or Linux, copy `node/test/peer.mjs` into the npm project. From `interop/go`, run the command below with the project's absolute path. `NodeToGo`, `GoToNode`, `BunToGo` and `GoToBun` must each report `PASS`.

```sh
TAILCAT_JS_SCRIPTS=/path/to/project go test -tags node -count=1 -timeout 5m -v -run '^TestNodeInterop$' .
```

These first versions have no provenance, so the workflow never accepts them. Automation starts with the next version.

#### Turn on automatic npm releases

Do this just before the next release. A new trust configuration must publish within [two days](https://docs.npmjs.com/trusted-publishers/#trusted-publisher-configuration-expiry); after that, delete and recreate it.

1. Check that the `npm` GitHub environment still requires a reviewer and only allows `v*` tags.
2. On all six packages, add a GitHub Actions trusted publisher: owner `rcanoff`, repository `tailcat-rust`, workflow `release.yml`, environment `npm`. Explicitly allow direct `npm publish`, not only the default staging. No npm token belongs in GitHub.
3. Run `gh variable set TAILCAT_NPM_PACKAGE -R rcanoff/tailcat-rust --body tailcat-napi`.
4. Follow the [shared release steps](#publishing), then approve `npm-publish`.
5. Install the new version in an empty project with npm and with Bun. Run `npm audit signatures` in the npm project.

#### Recover a failed npm release

- **Registry or network error:** run `gh run rerun RUN_ID --failed` on the release run. Do not re-run all jobs, which would repeat the crate upload. A retry skips versions with the same integrity and valid provenance, then publishes the rest.
- **Uploaded version not visible yet:** npm may have accepted it. Wait until `npm view NAME@VERSION` shows it, then retry as above. This does not need a new version.
- **Different integrity, or a visible version without provenance:** the workflow stops before uploading anything in that run. Find out who published that version. Never overwrite or unpublish it to make a retry pass; release a new patch version.
- **Missing first version, or a newer `latest`:** the workflow also stops before any upload. Complete the first npm release for every package, or release a version higher than `latest`.
- **CI packages expired after 90 days, or duplicated because someone re-ran all jobs:** leave them as they are and release a new patch version. Do not delete duplicates or rebuild packages for an existing version.
- **Stop npm releases:** reject the pending `npm` deployment and run `gh variable delete TAILCAT_NPM_PACKAGE -R rcanoff/tailcat-rust`. Crate releases continue.

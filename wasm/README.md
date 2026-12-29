# Loopback browser transport proof (#104)

Private test target only. Not a browser SDK or a release artifact. The native receiver links the unchanged `tailcat-rust` library. No root dependency, toolchain, trust-store or package changes are needed.

## Reproduce locally

Tested on macOS arm64 with Rust 1.100.1 (`20ddd0171`), its `wasm32-unknown-unknown` std, Go 1.27.5, Chrome for Testing headless shell 151.0.7922.34 and the pinned Go Tailcat v0.8.0. Start at the repository root with the locked Rust and Go dependencies cached, including the crates.io BoringTun archive. Use the actual pinned Cargo binary, not a caching wrapper: a reused Darwin archive contained zero Wasm objects.

One-time tooling for this host only, under an ignored directory. Downloads are limited to tool setup, not the test. The LLVM digest is from the installed Rust distribution manifest (`pkg.llvm-tools-preview.target.aarch64-apple-darwin.xz_hash`). The crates.io `wasm-bindgen-cli` 0.2.130 archive SHA-256 is `c37f6904387d19a319525c74af274c73912f3871c35555aa49f3ea64ebb2fc7a`.

```sh
set -eu
export RUSTUP_TOOLCHAIN=1.100.1
export PATH="$(dirname "$(rustup which cargo --toolchain 1.100.1)"):$PATH"
tools="$PWD/wasm/.probe.local"
mkdir -p "$tools"
CARGO_HOME="$tools/home" CARGO_NET_OFFLINE=false cargo install --locked --root "$tools/tools" --version '=0.2.130' wasm-bindgen-cli --bin wasm-bindgen
(
  cd "$tools"
  curl -fsSL https://static.rust-lang.org/dist/2026-11-27/llvm-tools-1.100.1-aarch64-apple-darwin.tar.xz -o llvm.tar.xz
  echo '82033b7ab7a1dfbf4a34e7520cc8d1c743561db5ddd26b0c555bf624dc30790f  llvm.tar.xz' | shasum -a 256 -c -
  tar xf llvm.tar.xz
)
export AR_wasm32_unknown_unknown="$tools/llvm-tools-1.100.1-aarch64-apple-darwin/llvm-tools-preview/lib/rustlib/aarch64-apple-darwin/bin/llvm-ar"
export PATH="$tools/tools/bin:$PATH"
export CARGO_NET_OFFLINE=true GOPROXY=off
export TAILCAT_CHROME="$HOME/Library/Caches/ms-playwright/chromium_headless_shell-1234/chrome-headless-shell-mac-arm64/chrome-headless-shell"
(cd interop/go && go test -tags browser -count=1 -timeout 5m -v -run '^TestBrowserTransport$' .)
wc -c wasm/target/site/browser_check_bg.wasm
(cd interop/go && go test -tags browser -count=1 -run '^TestBrowserEvidence$' .)
```

The `browser` tag keeps native gates independent of local browser tooling. Require the parent and each of the 15 named subtests exactly once; `fresh` runs two exchanges. The initial Go acceptance run failed with `../../wasm/build.sh: No such file or directory`. The evidence test rejects a queued ping without delivery, missing disposal and a still-active relay. Run `just check` separately on the same Rust toolchain for the original gates.

The private driver supplies framing. It advances writes only by the accepted count (zero means pending), then calls `finish_writing`. Reads return `undefined` while pending and zero at EOF after buffered bytes drain. The `binary` case offers up to 4097 bytes at once to force partial progress through 4096-byte sockets. The native test peer checks all 8193 bytes and EOF before returning their bitwise complement. The browser checks rejection of a subsequent write, every reply byte and EOF. Only observations, not stream bytes, go through `/step`.

## What the proof measures

Go owns the loopback DERP fixture, private TLS front end, ephemeral browser profile, native peer and deadlines. Only the disposable browser process trusts the fresh loopback certificate's SPKI. The private same-origin POST response carries the untouched native invitation, separately reported service public identity, fixture-approved native node and service port. The driver approves the WSS endpoint separately; its port need not match native DERP. The browser returns only its public identity and test observations. No invitation or application bytes appear in URLs or logs.

`pairing.js` adapts `src/protocol.rs` at `487f9f690801cd43b4cc6683f21c7a1e7def15cd` (BSD-3-Clause, see NOTICE). It accepts a strict private subset: canonical unpadded `tc` base64url, at most 64 KiB decoded, definite compact CBOR, nonzero distinct server and discovery keys, required nonzero classic PSK, one embedded region and one exactly approved node. No region lookup, hybrid, alternate nodes or trust overrides. The caller must provision a validated native node and canonical WSS `/derp` URL independently. Requires browser Uint8Array base64 support. The `unapproved` case also requires 16 offline pairing rejections and zero contacts. The binary test failed against a listener on 8443 before port selection; it now uses 8443 while the other cases use 4433.

The browser runs the RNG and clock preflight before each case. The WebAssembly endpoint performs DERP box authentication and registration, WireGuard and IPv6 TCP. The browser supplies WSS to `/derp` with `derp` negotiated. Both relay front ends terminate at the same real Tailscale DERP server. Only the endpoints see application bytes. The browser writes the example's single newline-framed request on port 4433 and half-closes. The native peer checks authenticated identity, complete request and EOF; the browser checks the exact reply and FIN. No request replay or reconnect.

Cases: enrolled control; default denial followed by enrollment with the same invitation and identity; unapproved destination before contact; independent untrusted certificate; removed subprotocol; split response; truncation; full bytes without EOF; relay cut after partial delivery; cancellation during upgrade and during read; stalled upgrade; outbound byte-budget refusal; two fresh sessions. The browser cannot distinguish handshake rejection reasons, so Go checks TLS contact and negotiated upstream upgrade separately. The operation deadline is 3.5 s; missing WebSocket close after another 500 ms fails distinctly. The outer case limit is 18 s. The queue case lowers the adapter's send budget to 32 bytes during authentication; this is not a sustained-load benchmark.

Before enrollment Go requires one registration matching both DERP sender and advertised browser key written toward the native peer, not just queued by Wasm. This measures forwarding, not native parsing. The peer reports zero operations for denial and one for the subsequent control. Only this retry retains the identity and invitation.

The `fresh` case runs twice in one page on the same relay. After the first session and identity are freed and its WSS handler exits, Go verifies one operation and waits for the native service to exit. A new service supplies a distinct invitation for the second browser identity. Both Go and the page reject invitation reuse. The second exchange must independently complete one operation, dispose its session and identity, and leave no active browser relay handler before teardown.

Baseline observations (df93ff1): release Wasm 401,892 bytes; linear memory 1,179,648 bytes at result time in each case (not browser RSS); control receiver CPU 98.913 ms in one run. Control subtest 0.86 s, full parent 26.41 s including builds. Isolated preflight also passed in WebKit. Full exchanges were tested only in Chromium on this host. No public network path, production invitation parser in Wasm, direct UDP, hybrid mode, reconnect, broad browser compatibility or production resource guarantee is claimed.

## Source and notices

Adapted only the client-side registration, address mapping, DERP framing/authentication, tunnel and socket device from `src/{protocol,derp,wire,runtime}.rs` and example framing from `examples/common/mod.rs` at `8253d14ea1f86adeeba34e6e11fb3c161101eb33`. `build.sh` checks SHA-256 of those inputs. The separate target replaces native Tokio networking and scheduling with browser WSS and bounded, single-session polling. It does not import the native server or proxy application plaintext. Preserve [the project license](../LICENSE), [inherited notices and original revisions](../THIRD_PARTY_NOTICES.md) and [dependency notices](../DEPENDENCY_LICENSES.txt).

`prepare.sh` verifies the crates.io BoringTun 0.7.1 archive against the native lock before unpacking locally. `clock.patch` replaces only the clock providers in that copy with web-time 1.1.0; the handshake wall clock is distinct from monotonic elapsed time. Defaults remain off. getrandom 0.2.17 uses its JS backend, js-sys 0.3.107 and wasm-bindgen 0.2.130. Registry checksums are in `Cargo.lock`. See [BSD and MIT/Apache notices](NOTICE) and [LLVM tools notice](LLVM-NOTICE). Generated source, binaries, isolated tools and browser state do not belong in version control.

# Local browser client (#106) and loopback proof (#104)

Local only, not a release artifact. The native receiver links the unchanged `tailcat-rust` library. No root dependency, toolchain, trust-store or package changes are needed.

After the environment setup below, run `sh wasm/build.sh` and
`(cd wasm/target/bundle && shasum -a 256 -c SHA256SUMS)`. Serve this directory
intact under any HTTPS prefix with JavaScript and `application/wasm` MIME
types. Replace it as a unit: `SOURCE` records Git HEAD plus actual input hashes
(including uncommitted changes); `SHA256SUMS` identifies the matching output,
not a signature. Only `client.js` is the interface. The proof-only preflight
build, enrollment endpoint and application framing are not part of the bundle.

```js
import { createIdentity } from './assets/local/client.js';

// Host provides authenticated enrollment, independent configuration and framing.
export async function exchange(enroll, {expected, native, approved, port}, request, consume, signal) {
    const id = await createIdentity();
    try {
        const {offer, relay} = await enroll(id.publicKey);
        const stream = id.open({offer, relay, expected, native, approved, port, signal, timeoutMs:10000});
        for (let n = 0; n < request.length;) {
            n += await stream.write(request.subarray(n, n + 65536));
        }
        await stream.finishWriting();
        const buf = new Uint8Array(4096);
        for (;;) {
            const n = await stream.read(buf);
            if (!n) return;
            consume(buf.subarray(0, n)); // consume synchronously before reuse
        }
    } finally { await id.close(); }
}
```

Enroll the 32-byte public key, never the private identity. Keep the private `tc`
offer out of logs, storage and URLs. Pin `expected` (32 server public bytes),
`approved` (canonical `wss://host[:port]/derp`) and `native` independently of
the offer: `{h,t,4,6,s,d}` denotes hostname, TLS name, IPv4, IPv6, STUN and DERP
ports for that same relay. Use empty strings/zero for absent fields. Select
TCP port 1–65535. `open` validates synchronously; I/O waits for connection.

One active stream per identity, one pending read and one write or finish.
To receive one stream, import `Server` from `client.js`. Call
`await Server.start({relay, approved, native, timeoutMs, signal, budget})`
with the same relay policy as above, then `await server.allow(peerKey)` with
one independently trusted 32-byte Uint8Array. No peer is allowed by default.
Call `const listener = await server.listen(port)` before sharing the private
`server.address()` and pin `server.publicKey` separately. The listening port
is `listener.port`. `await listener.accept({signal})` returns the stream and
its authenticated `peerKey` only after TCP connects. Cancelling this wait
leaves the listener open. Closing the listener leaves an accepted stream open.
Always `await server.close()` in `finally`; start a fresh server for another
session. The server deadline runs from listen through stream close. A
well-formed registration from an unlisted peer ends the wait immediately
with `denied`; a wrong PSK can leave
the listener waiting until `deadline` because only the dialer sees the mismatch.

Use nonempty Uint8Array views up to 65536 bytes, unchanged until settlement.
Writes return accepted bytes, reads return bytes filled or zero at EOF.
`finishWriting()` ends only output and waits under the stream deadline for
TCP acknowledgement of accepted bytes and FIN, even after peer EOF. This
does not prove the peer application consumed the data. Await finish before
closing; `close()` cancels pending work rather than flushing it.
`budget` can lower the 65536-byte WebSocket send ceiling. The required integer
`timeoutMs` (1–2147483647) covers the entire stream, not loading or enrollment.
AbortSignal cancellation or `close()` rejects pending I/O; await stream close
for the terminal status (`closed` normally, `cancelled` on abort, or
`close-timeout` if WebSocket closure takes more than 500 ms).
Identity close also closes its stream. No reconnect or replay. Use a fresh
identity for a new enrollment. Errors are short strings: check MIME/path for
`wasm-load`, pins and invitation for `policy`, TLS/subprotocol for `handshake`,
operation ordering for `busy`/`finished`, sizes for `capacity`. Treat `deadline`,
`cancelled`, `interrupted` and transport errors as terminal; delivery may be partial.

## Choosing a relay

```js
import {fetchDerpMap, fastestRegion, Server} from './assets/local/client.js';

const regions = await fetchDerpMap({signal, timeoutMs:10000});
const allowed = regions.filter(json => approve(JSON.parse(json)));
const region = await fastestRegion(allowed, {signal, timeoutMs:10000});
const server = await Server.start({region, signal, timeoutMs:10000});
// On the other peer, after independent approval and authenticated pairing:
// id.open({region, offer, expected, port, signal, timeoutMs:10000})
```

`fetchDerpMap` returns an array of Go DERP Region JSON **strings**, like
Node's `region`. It reads `https://tailcat.dev/derpmap.json` or an explicit
HTTPS `url` without redirects or credentials. The map must be `application/json`
and at most 1 MiB after decompression. This is deliberately tighter than native
because JSON parsing on the browser main thread cannot be interrupted. No relay
is contacted by this call. Both helpers accept at most 256 regions and 64 nodes
per region. Region codes, region names and node names must be well-formed
Unicode of at most 256 UTF-16 code units each.

Keep the returned strings unchanged. `fastestRegion` and both roles require
exactly this compact serialization, including key order. The map reader drops
fields outside native `Region` and `Node`, including `CanPort80`.

`fastestRegion` is optional: pick an approved entry directly to avoid probing.
It measures the first non-STUN-only node per region, four probes at a time,
from WebSocket creation to the binary DERP server key, allowing three seconds
per node. It closes without sending client-info or application messages.
Both helpers accept an AbortSignal and a total `timeoutMs` (default 10000).
They reject with `RelayError`; inspect `code` for `policy`, `invalid-map`
(including fetch failures), `unavailable`, `cancelled` or `deadline`.

**Both peers must use the same region.** Share the selected JSON during
authenticated pairing, not two independent speed tests. Treat `region` as
an explicit approval, never as information to trust from the invitation.
It supplies `native`, `relay` and `approved` using the same first relay node
and DERPPort (default 443). Omit `native` even if it matches. If supplied,
`relay` and `approved` must each exactly match the derived canonical WSS URL.
Browser WSS uses HostName and normal browser TLS,
not native address or certificate overrides. Use the original explicit pins
instead for separate native and browser endpoints.

`consumer.html` is a separate executable consumer in the Go test below.
It checks missing Wasm, a binary reversal on 9031, a final binary write after
peer EOF, pending read settlement and terminal close/abort status. The native
service verifies the final bytes and EOF and counts operations to reject replay.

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
(cd interop/go && go test -tags browser -count=1 -timeout 5m -v -run '^TestBrowser' .)
wc -c wasm/target/bundle/browser_check_bg.wasm
```

The `browser` tag keeps native gates independent of local browser tooling. Require the 15 original, four consumer, four listener and 21 region subtests exactly once (see `interop/go/browser_regions_test.go`). `fresh`, `accept-native` and `accept-browser` each run two exchanges. The second browser exchange uses `region` on both sides. The listener cases check 8193 bytes each way and EOF, plus separate unlisted and wrong-PSK refusals. The evidence test rejects a queued ping without delivery, missing disposal and a still-active relay. Run `just check` separately on the same Rust toolchain for the original gates.

The private driver supplies framing. It advances writes only by the accepted count, then awaits `finishWriting()`. Reads resolve to zero at EOF after buffered bytes drain. The `binary` case offers up to 4097 bytes at once to force partial progress through 4096-byte sockets. The native test peer checks all 8193 bytes and EOF before returning their bitwise complement. The browser checks rejection of a subsequent write, every reply byte and EOF. Only observations, not stream bytes, go through `/step`.

## What the proof measures

Go owns the loopback DERP fixture, private TLS front end, ephemeral browser profile, native peer and deadlines. Only the disposable browser process trusts the fresh loopback certificate's SPKI. The private same-origin POST response carries the untouched native invitation, separately reported service public identity, fixture-approved native node and service port. The driver approves the WSS endpoint separately; its port need not match native DERP. The browser normally returns only its public identity and test observations. In `accept-native`, it also posts a private invitation to `/step` for the native dialer. This secret transfer trusts the loopback-only harness. No invitation or application bytes appear in URLs or logs.

Browser invitations are byte-compatible with native compact output. `server.address()` omits empty node strings and zero ports, applies the 64 KiB limit to that compact form, and requires the same host syntax as relay selection (253 characters maximum). Older invitations with explicit defaults still work. Pairing uses the native Rust parser with stricter browser checks: canonical unpadded `tc` base64url, at most 64 KiB decoded, definite minimally encoded CBOR, nonzero distinct server and discovery keys, required nonzero classic PSK, one embedded region and one exactly approved node. No region lookup during pairing, hybrid, alternate nodes or trust overrides. The caller must provision an approved region or independent native and WSS pins. The `unapproved` case requires 16 offline pairing rejections and zero contacts.

Unlike the previous browser listener, the browser now follows native behavior and ignores registration pings with an all-zero sender instead of returning `denied`. The listener keeps waiting for the listed peer until the original deadline.

The browser runs the RNG and clock preflight before each case. The WebAssembly endpoint performs DERP box authentication and registration, WireGuard and IPv6 TCP. The browser supplies WSS to `/derp` with `derp` negotiated. Both relay front ends terminate at the same real Tailscale DERP server. Only the endpoints see application bytes. The browser writes the example's single newline-framed request on port 4433 and half-closes. The native peer checks authenticated identity, complete request and EOF; the browser checks the exact reply and FIN. No request replay or reconnect.

Cases: enrolled control; default denial followed by enrollment with the same invitation and identity; unapproved destination before contact; independent untrusted certificate; removed subprotocol; split response; truncation; full bytes without EOF; relay cut after partial delivery; cancellation during upgrade and during read; stalled upgrade; outbound byte-budget refusal; two fresh sessions. The browser cannot distinguish handshake rejection reasons, so Go checks TLS contact and negotiated upstream upgrade separately. The operation deadline is 3.5 s; missing WebSocket close after another 500 ms fails distinctly. The outer case limit is 18 s. The queue case lowers the adapter's send budget to 32 bytes during authentication; this is not a sustained-load benchmark.

Before enrollment Go requires one registration matching both DERP sender and advertised browser key written toward the native peer, not just queued by Wasm. This measures forwarding, not native parsing. The peer reports zero operations for denial and one for the subsequent control. Only this retry retains the identity and invitation.

The `fresh` case runs twice in one page on the same relay. After the first session and identity are freed and its WSS handler exits, Go verifies one operation and waits for the native service to exit. A new service supplies a distinct invitation for the second browser identity. Both Go and the page reject invitation reuse. The second exchange must independently complete one operation, dispose its session and identity, and leave no active browser relay handler before teardown.

Baseline observations (df93ff1): release Wasm 401,892 bytes; linear memory 1,179,648 bytes at result time in each case (not browser RSS); control receiver CPU 98.913 ms in one run. Control subtest 0.86 s, full parent 26.41 s including builds. Isolated preflight also passed in WebKit. Full exchanges were tested only in Chromium on this host. Authentication and data exchange through a public relay remain unverified. No production invitation parser in Wasm, direct UDP, hybrid mode, reconnect, broad browser compatibility or production resource guarantee is claimed.

## Public discovery check — 2027-01-01

From `http://localhost` in a fresh Chrome for Testing 151.0.7922.34 profile,
`fetchDerpMap()` fetched and validated the public map cross-origin in 373 ms.
`fastestRegion` probed all four regions concurrently and selected `fra` in
816 ms overall. Times from WebSocket creation to the server-key frame:

| Region code | Time (ms) |
| --- | ---: |
| nyc | 311 |
| sfo | 554 |
| fra | 62 |
| tok | 814 |

Each probe stopped before client-info. No authentication or application
data was sent. These timings reflect one network path, not a global ranking.

## Public relay WebSocket check — 2026-12-31 (#103)

From `http://localhost`, Google Chrome for Testing 151.0.7922.34 and Safari 27.2 (22625.2.8.11.9) on macOS each opened `wss://<host>/derp` in two [public relay regions](https://tailcat.dev/derpmap.json): New York City (301, `tc301a.ipn.dev`) and Frankfurt (303, `tc303a.ipn.dev`).

All four connections negotiated `derp` and received a binary server-key frame (type 1, 45 bytes total: 5-byte header, 8-byte DERP magic and a nonzero 32-byte key). The check stopped before client-info; it did not test authentication or send application data.

## Source and notices

The browser crate compiles `src/{protocol,wire_codec,admission,error}.rs` directly by path from the same checkout. These modules supply native identities, keys, relay types, compact invitations, IPv6 mapping, discovery, frame checks, headers and authenticated boxes. The browser keeps its own WSS, session and TCP drivers with bounded single-session polling instead of Tokio.

`build.sh` checks SHA-256 only for mirrored sources: `src/{derp,runtime,wire,relay_map}.rs` and `examples/common/mod.rs`. These adaptations began at `8253d14ea1f86adeeba34e6e11fb3c161101eb33`, before the native relay-map and wire-codec split. Preserve [the project license](../LICENSE), [inherited notices and original revisions](../THIRD_PARTY_NOTICES.md), [dependency notices](../DEPENDENCY_LICENSES.txt) and the [browser lock inventory](NOTICE). The inventory lists all locked packages except `browser-check`, including target-specific dependencies, from `cargo metadata --locked --format-version 1 --manifest-path wasm/Cargo.toml`.

`prepare.sh` verifies the crates.io BoringTun 0.7.1 archive against the native lock before unpacking locally. `clock.patch` replaces the clock providers in that copy with web-time 1.1.0 and clears its stored PSK on drop. BoringTun session keys are not cleared on close. Defaults remain off. getrandom 0.2.17 uses its JS backend, js-sys 0.3.107 and wasm-bindgen 0.2.130. Registry checksums are in `Cargo.lock`. See [BSD and MIT/Apache notices](NOTICE) and [LLVM tools notice](LLVM-NOTICE). Generated source, binaries, isolated tools and browser state do not belong in version control.

The session stack scrub is sized for this build, so rerun the memory-disposal tests whenever the compiler, release profile or BoringTun changes.

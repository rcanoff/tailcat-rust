# Local browser client (#106) and loopback proof (#104)

Local only, not a release artifact. The native receiver links the unchanged `tailcat-rust` library. No root dependency, toolchain, trust-store or package changes are needed.

After the environment setup below, run `sh wasm/build.sh` and
`(cd wasm/target/bundle && shasum -a 256 -c SHA256SUMS)`. Serve this directory
intact under any HTTPS prefix with JavaScript and `application/wasm` MIME
types. Replace it as a unit: `SOURCE` records Git HEAD plus actual input hashes
(including uncommitted changes); `SHA256SUMS` identifies the matching output,
not a signature. Only `index.mjs` is the interface (`index.d.mts` for types). The proof-only preflight
build, enrollment endpoint and application framing are not part of the bundle.

```js
import {init, Identity, Client} from './assets/local/index.mjs';
await init(); // sibling tailcat_bg.wasm, or pass its URL or bytes

// Host provides authenticated enrollment, independent configuration and framing.
export async function exchange(enroll, {expected, native, approved, port}, request, consume, signal) {
    const identity = Identity.generate();
    try {
        const {offer, relay} = await enroll(identity.publicKey);
        const client = await Client.connect(offer, {identity, relay, expected, native, approved, signal});
        const stream = await client.dial(port, {signal});
        for (let n = 0; n < request.length;) {
            n += await stream.write(request.subarray(n, n + 65536), {signal});
        }
        await stream.finishWriting({signal});
        const buf = new Uint8Array(4096);
        for (;;) {
            const n = await stream.read(buf, {signal});
            if (!n) return;
            consume(buf.subarray(0, n)); // consume synchronously before reuse
        }
    } finally { await identity.close(); }
}
```

Enroll the 32-byte public key, never the private identity. Keep invitations and
`exportSecret()` bytes out of logs, storage and URLs. Restore a saved identity
with `Identity.fromSecret(bytes)`. Keys are fresh Uint8Array copies. Browser-only
`identity.close()` disposes the identity and closes its endpoint.

`validateInvitation(text)` returns the server key without granting trust. If
you enrolled that key separately, pass it as `expected`: a mismatch fails
before network contact. **Change from the old browser API:** omitting `expected`
trusts the private invitation and its PSK, as in Node. This never approves a
relay. Both endpoints require an independently approved `region` or explicit
`relay`, `approved` (same canonical `wss://host[:port]/derp`) and `native`
(`{h,t,4,6,s,d}`: hostname, TLS name, IPv4, IPv6, STUN and DERP ports; use
empty strings/zero for absent fields). Missing approval is `InvalidInputError`
with `ERR_TAILCAT_INVALID_OPTIONS`. There is no implicit relay map.

`Client.connect` authenticates the relay only. `dial(port)` registers once
and waits for the TCP handshake. One endpoint per identity, one session per
endpoint, no replay. Only virtual ports 1–65535: no ephemeral 0, local TCP
listeners, system sockets, direct connections, `udp` or `networkChanged`.
Browsers control network routing and TLS. No `admission: 'any'`.

To receive, call `await Server.start({identity, region})` (identity optional;
each start creates a fresh PSK), then `await server.allow(peerKey)` with
one independently trusted 32-byte Uint8Array. No peer is allowed by default.
Call `const listener = await server.listen(port)` before sharing the private
`server.address()` and pin `server.publicKey` separately. The listening port
is `listener.port`. `await listener.accept({signal})` returns the stream and
its authenticated `peerKey` only after TCP connects. Cancelling this wait
leaves the listener open. Closing the listener leaves an accepted stream open.
Always `await server.close()` in `finally`; start a fresh server for another
session. `await server.revoke(key)` removes the grant and terminates matching
pending or active work locally; no remote notification is guaranteed. Unlisted
registration ends the wait with `AdmissionError`. A wrong PSK can leave the
listener waiting because only the dialer sees the mismatch.

Use nonempty Uint8Array views up to 65536 bytes. Keys and write sources are
copied during the call. A read destination is filled just before the read
resolves; if it was detached or shrunk by then, the stream ends with
`InvalidInputError`. Writes return accepted bytes, reads return bytes filled
or zero at EOF.
`finishWriting()` ends only output and waits for
TCP acknowledgement of accepted bytes and FIN, even after peer EOF. This
does not prove the peer application consumed the data. Await finish before
closing; `close()` cancels pending work rather than flushing it.
`drain(timeoutMs, {signal})` waits for finished output; it doesn't initiate FIN.
`TailcatStream` is not a Node Duplex or Web Streams adapter. One read and
one write or finish can be pending. `budget` can lower the 65536-byte WebSocket
send ceiling; overflow terminates the stream. `cancel()` aborts it immediately.

Methods need the original library object as receiver, not a `Proxy` of it.

All waits accept `{signal, timeoutMs}` (integer 1–2147483647). Each call reads
its options once and validates them, then checks the signal, then acts. Invalid
input is therefore reported even when the signal is already aborted. Setup, relay
helpers and close default to 10 seconds, with a 500 ms WebSocket close cap.
`drain` requires its positional timeout. The connect signal can also cancel
the authenticated idle client until `dial` starts. A dial deadline is reported
as `HandshakeError` with `TIMED_OUT`. `accept`, `read`, `write` and
`finishWriting` have no default deadline. A timed-out or aborted accept
leaves the listener usable. I/O timeout or cancellation is terminal: later
I/O and stream close reject with the same error; delivery may be partial.
There is no session deadline or extra idle heartbeat. The browser answers
DERP pings. Supply a signal or timeout to bound waits on a silent connection.

### Migrating string errors

Inspect `error.code` (prefix `ERR_TAILCAT_` except `ABORT_ERR`). No raw causes.

| Old tag | Class and code suffix |
|---|---|
| policy, peer, offer | InvalidInputError: INVALID_OPTIONS, INVALID_KEY, INVALID_ADDRESS, INVALID_REGION, INVALID_PORT, INVALID_TIMEOUT, PSK_REQUIRED or UNSUPPORTED_HYBRID by cause |
| policy (pin mismatch), invalid-map, unavailable, handshake, protocol | RelayError: UNAPPROVED_RELAY, MAP_UNAVAILABLE or RELAY_UNAVAILABLE |
| greeting, auth, derp | RelayError: RELAY_UNAVAILABLE during relay setup |
| tunnel, reset during dial | HandshakeError: DISCOVERY_FAILED or CONNECTION_REFUSED |
| denied | AdmissionError: PERMISSION_DENIED |
| busy, capacity, empty-buffer | CAPACITY at the failing stage |
| closed, finished | StreamError: CLOSED |
| interrupted, transport, reset, packet, route, listen, connect, receive, send, encrypt, timer, tunnel after establishment | StreamError: IO |
| cancelled | AbortError: ABORT_ERR |
| deadline, close-timeout | TimeoutError: TIMED_OUT |
| wasm-load, state | WasmLoadError or current stage: INTERNAL |

## Choosing a relay

```js
import {init, fetchDerpMap, fastestRegion, Server} from './assets/local/index.mjs';
await init();

const regions = await fetchDerpMap({signal, timeoutMs:10000});
const allowed = regions.filter(json => approve(JSON.parse(json)));
const region = await fastestRegion(allowed, {signal, timeoutMs:10000});
const server = await Server.start({region, signal, timeoutMs:10000});
// On the other peer, after independent approval and authenticated pairing:
// const client = await Client.connect(offer, {region, expected, identity, signal});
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
Map failures and unsuccessful probes use `RelayError`; see the table above.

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
(cd interop/go && go test -tags browser -count=1 -timeout 10m -v -run '^TestBrowser' .)
wc -c wasm/target/bundle/tailcat_bg.wasm
node --test wasm/*.test.mjs
sh wasm/typecheck.sh # tsc on PATH and Node dev types installed under node/
```

The `browser` tag keeps native gates independent of local browser tooling. Require all transport, consumer, listener and region subtests exactly once. `fresh`, `accept-native` and `accept-browser` each run two exchanges. The second browser exchange uses `region` on both sides. Listener cases check 8193 bytes each way and EOF, unlisted and wrong-PSK refusals, and local revocation. Idle and invalid-dial cases check optimized Wasm memory after disposal.

On macOS enable **Safari Settings → Developer → Allow remote automation** once, or authenticate `safaridriver --enable`. The harness never changes this setting. Turn it off manually afterwards if desired. Safari needs a logged-in desktop, uses a visible automation window and permits one session at a time. Go opens Safari in the background before each session, deletes the automation session and reaps its driver, without quitting personal windows. The disposable GitHub macOS runner enables automation before testing.

Tested with Chrome for Testing 151.0.7922.34 and Safari 27.2 (safaridriver 22625.2.8.11.9). A macOS run has 65 named cases: the 52 Chrome cases under their own names, plus six pairings and seven failure cases. Linux runs 55 and explicitly excludes the ten Safari cases; missing tools or cases on supported platforms fail.

Pairings are named server-client: `Chrome-Safari`, `Safari-Chrome`, `Rust-Chrome`, `Chrome-Rust`, `Rust-Safari` and `Safari-Rust`. Each exchanges 8193 bytes each way, verifies every byte and EOF, closes and repeats. The second cross-browser session uses region selection.

Chrome runs each failure below under its plain name and Safari under `Safari/<name>`. The refused upgrade is `Chrome/relay-refused` and `Safari/relay-refused`.

| Case | Outcome |
| --- | --- |
| `accept-unlisted` | `ERR_TAILCAT_PERMISSION_DENIED` at the listener, `HandshakeError` `ERR_TAILCAT_TIMED_OUT` at the dialer |
| `accept-psk` | `ERR_TAILCAT_TIMED_OUT` at the listener, `HandshakeError` `ERR_TAILCAT_DISCOVERY_FAILED` at the dialer |
| `relay-refused` | `RelayError` `ERR_TAILCAT_RELAY_UNAVAILABLE` |
| `cancel` | `AbortError` `ABORT_ERR` |
| `interrupt` | `StreamError` `ERR_TAILCAT_IO` |
| `truncated` | `incomplete`: the short reply ends in a normal EOF, which the caller's framing must detect |

The fixture checks timers, sockets and relay exits. Safari may report close before the pending upgrade disconnects; its cancellation case allows eight seconds for the observed disconnect, Chrome two.

The private driver supplies framing. It advances writes only by the accepted count, then awaits `finishWriting()`. Reads resolve to zero at EOF after buffered bytes drain. The `binary` case offers up to 4097 bytes at once to force partial progress through 4096-byte sockets. The native test peer checks all 8193 bytes and EOF before returning their bitwise complement. The browser checks rejection of a subsequent write, every reply byte and EOF. Only observations, not stream bytes, go through `/step`.

## What the proof measures

Go owns the loopback DERP fixture, private TLS front end, native peer and deadlines. Chrome pins the fresh certificate's SPKI in a disposable profile. Safari's `acceptInsecureCerts` applies to all requests in the automation session, including WSS, so only loopback pages and fixtures run there. No certificate or trust setting is installed. The independent untrusted-certificate control runs in Chrome. The private same-origin POST response carries the untouched native invitation, separately reported service public identity, fixture-approved native node and service port. The driver approves the WSS endpoint separately; its port need not match native DERP. The browser normally returns only its public identity and test observations. In `accept-native`, it also posts a private invitation to `/step` for the native dialer. Cross-browser peers exchange their setup through `/bridge` and application data only over DERP. These secret transfers trust the loopback-only harness. No invitation or application bytes appear in URLs or logs.

Browser invitations are byte-compatible with native compact output. `server.address()` omits empty node strings and zero ports, applies the 64 KiB limit to that compact form, and requires the same host syntax as relay selection (253 characters maximum). Older invitations with explicit defaults still work. Pairing uses the native Rust parser with stricter browser checks: canonical unpadded `tc` base64url, at most 64 KiB decoded, definite minimally encoded CBOR, nonzero distinct server and discovery keys, required nonzero classic PSK, one embedded region and one exactly approved node. No region lookup during pairing, hybrid, alternate nodes or trust overrides. The `unapproved` case requires 13 offline pairing rejections and zero contacts; three invalid ports are checked after relay authentication.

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

`build.sh` checks SHA-256 only for mirrored sources: `src/{derp,runtime,wire,relay_map}.rs` and `examples/common/mod.rs`. These adaptations began at `8253d14ea1f86adeeba34e6e11fb3c161101eb33`, before the native relay-map and wire-codec split. Preserve [the project license](../LICENSE), [inherited notices and original revisions](../THIRD_PARTY_NOTICES.md), [dependency notices](../DEPENDENCY_LICENSES.txt) and the [browser lock inventory](NOTICE). The inventory lists all locked packages except `tailcat-wasm`, including target-specific dependencies, from `cargo metadata --locked --format-version 1 --manifest-path wasm/Cargo.toml`.

`prepare.sh` verifies the crates.io BoringTun 0.7.1 archive against the native lock before unpacking locally. `clock.patch` replaces the clock providers in that copy with web-time 1.1.0 and clears its stored PSK on drop. The crate's allocator clears every heap block when it is freed, and pairing clears the stack it used, so invitation bytes do not outlive a call whatever its outcome. BoringTun session keys are not cleared on close. Defaults remain off. getrandom 0.2.17 uses its JS backend, js-sys 0.3.107 and wasm-bindgen 0.2.130. Registry checksums are in `Cargo.lock`. See [BSD and MIT/Apache notices](NOTICE) and [LLVM tools notice](LLVM-NOTICE). Generated source, binaries, isolated tools and browser state do not belong in version control.

The session stack scrub is sized for this build, so rerun the memory-disposal tests whenever the compiler, release profile or BoringTun changes.

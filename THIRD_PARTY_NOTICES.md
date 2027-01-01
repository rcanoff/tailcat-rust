# Third-party notices

This independent project is not maintained or endorsed by Tailscale or the authors of tailcat-rs.

| Reference | Revision | Use |
| --- | --- | --- |
| [Tailscale Tailcat v0.8.0](https://github.com/tailscale/tailcat/tree/b9491c13c63925af4119aca70bd21b1691ff3d5b) | `b9491c13c63925af4119aca70bd21b1691ff3d5b` | Go compatibility reference, test-only |
| [Tailscale net/stun](https://github.com/tailscale/tailscale/blob/6a92f86aceb2/net/stun/stun.go) | `v1.105.0-pre.0.20261118173401-6a92f86aceb2` | Wire reference for Rust binding requests and the Go interoperability tests |
| [spullara/tailcat-rs](https://github.com/spullara/tailcat-rs/tree/b24e19b9624049c269e689edeacee4e871884d81) | `b24e19b9624049c269e689edeacee4e871884d81` | Source of the native TCP transport and historical comparison baseline |

Adapted the native protocol, DERP framing, TCP runtime and listener from that Rust revision into `src/{protocol,relay_map,derp,wire,wire_codec,discovery,runtime,client,server,listener}.rs`. Removed CLI disk caching, forwarding services, application datagrams and implicit secret serialization. The test-only local relay in `tests/support/relay.rs` uses a pinned certificate. Added strict classic-address validation, destination approval, bounded relay recovery, authenticated route expiry, dual-stack STUN, peer-key admission, network recovery, HTTP CONNECT and WebSocket fallback, and readiness-driven TCP with bounded application buffers. The native crate includes no application services, browser code or vendored WireGuard implementation.

The unpublished `tailcat-wasm` crate in `wasm/` compiles `src/{protocol,wire_codec,admission,error}.rs` from the same checkout and adapts the native relay, session and TCP code for browsers. It builds a locally patched copy of BoringTun 0.7.1. Its bundle carries [its own notices and locked dependency inventory](wasm/NOTICE) and the [LLVM notice](wasm/LLVM-NOTICE); ship both with `tailcat.js` and `tailcat_bg.wasm`, along with the files listed below.

The DERP TLS client and loopback fixture select rustls's supported AWS-LC provider explicitly instead of the deprecated ring provider. The WireGuard and address protocols are unchanged.

## Binary redistribution

Ship this file, [the project license](LICENSE) and [the locked dependency notices](DEPENDENCY_LICENSES.txt) with binary distributions. The inventory includes normal and build dependencies for macOS arm64, Linux x86-64 and Windows x86-64 MSVC; test-only Go and Rust comparison peers are not part of the crate. Re-evaluate the exact resolved graph, optional features and native components when embedding this library. The AWS-LC notices below the inventory cover bundled native code. The HTTP client also brings in ring; selecting AWS-LC for the DERP handshake does not remove that dependency.

These references carry the following BSD-3-Clause notice.

```text
BSD 3-Clause License

Copyright (c) 2020 Tailscale Inc & contributors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## BoringTun

The native library links Cloudflare's [BoringTun 0.7.1](https://github.com/cloudflare/boringtun/blob/051c9d47dc9c5cb36e461b7d36dcd673820dc98b/LICENSE.md) from crates.io. Include this notice with binary redistributions:

```text
Copyright (c) 2019 Cloudflare, Inc. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
    2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
    3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## WebSocket relay transport

[tokio-websockets 0.13.4](https://docs.rs/crate/tokio-websockets/0.13.4/source/LICENSE), [bytes 1.12.2](https://docs.rs/crate/bytes/1.12.2/source/LICENSE) and [simdutf8 0.1.5](https://docs.rs/crate/simdutf8/0.1.5/source/LICENSE-MIT) are used under the MIT license. Include these notices when redistributing their code:

```text
Copyright (c) 2018 Carl Lerche
Copyright (c) 2021 Jens Reidel

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

# Tailcat for Node.js

Use `tailcat-napi` to host a service or connect from a Node.js process. It runs the native transport in the same process, includes TypeScript declarations and exposes standard Node.js duplex streams.

## Install and check the native add-on

Use Node.js 22.14 or later. Leave optional dependencies enabled so npm can install the binary for your [platform](javascript.md#install).

```sh
npm install tailcat-napi
node -e "console.log(require('tailcat-napi').Identity.generate().publicKey.length)"
```

Expect `32`, the public key length. This check is offline and does not print the key. It creates a temporary identity, not one you should enroll.

## Choose a stream pattern

- **Request and reply:** call `stream.end(request)` to finish sending and keep reading. Bound the total response size. On a server that must reply after EOF, use `stream.iterator({ destroyOnReturn: false })`.
- **File transfer:** use `pipeline` from `node:stream/promises` or wait for `drain` when `write()` returns `false`. A local write is not a delivery receipt.
- **Shutdown:** attach an `error` listener to every stream, cancel pending calls with an `AbortSignal`, finish active writes and await `drain()` before `close()`.

Start with the [TypeScript client and server](javascript.md#example), [pair with Swift](guide.md#how-do-i-pair-a-nodejs-or-bun-server-with-a-swift-client), or [connect Node.js to a Rust service behind NAT](node-rust-p2p.md).

For a service that wraps each accepted stream in mutual TLS, see [stream Ollama replies to an iPhone](iphone-ollama.md).

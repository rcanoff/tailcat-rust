# Tailcat for Bun

Bun loads the same `tailcat-napi` binary as Node.js. Use it in a Bun process as a client or a server, not in JavaScript sent to a browser.

## Install and check the native add-on

Use Bun 1.4.2 or later on a [supported platform](javascript.md#install). Install the optional dependencies on the target operating system and CPU rather than copying `node_modules` from another machine.

```sh
bun add tailcat-napi
bun -e "console.log(require('tailcat-napi').Identity.generate().publicKey.length)"
```

Expect `32`. This creates a temporary identity in memory without contacting a relay. For a real connection, save the identity securely and enroll only its public key.

## Run the examples with Bun

- **Bun to Rust:** save the [cross-language example](interop.md#try-nodejs-or-bun-against-rust) as `ping.mjs` and run `bun ping.mjs`. Give each side the same trusted region file.
- **Bun to Node.js:** use the [shared TypeScript module](javascript.md#example) with `serve` on one peer and `ask` on the other. Bun can import the `.ts` module directly. If your type checker needs the Node.js declarations, run `bun add -d @types/node`.
- **Bun to Swift:** [start a Bun service](guide.md#how-do-i-pair-a-nodejs-or-bun-server-with-a-swift-client) without `region`. Issue a new invitation on each restart and require mutual TLS over the Swift forward.

`TailcatStream` is a Node-compatible `Duplex`, not a Web `ReadableStream`. See [stream lifetime and error handling](javascript.md#streams) before adding retries.

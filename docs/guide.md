# How do I run a Tailcat service behind NAT?

Run the Tailcat server inside your Rust, Node.js or Bun app. Both peers need outbound access to a DERP relay. You don't need to forward a port on your router or run a separate daemon.

1. Verify the Tailcat client's 32-byte public key over an authenticated channel. Allow only that key on the server.
2. Listen on a virtual TCP port such as `4433`. This does not open port `4433` on the host. Once the listener is ready, send the invitation privately over an authenticated channel. It contains a preshared key.
3. Connect the client with the invitation and dial the same virtual port. Accept the stream in your app and authorize each request.

For a [Swift client](ios.md), issue an invitation with a relay map region ID. Forward the virtual port to loopback and require mutual TLS between the app and the service.

## How do I connect two Rust applications behind NAT?

Run `cargo build --locked --examples` in a checkout. Use the [pairing walkthrough](https://github.com/rcanoff/tailcat-rust#pair-two-processes) in two terminals. Use separate private working directories, the same trusted relay region and the example binaries from the build. Success means the client sent `ping\n`, closed its write half and verified `pong\n` followed by EOF. Either a direct or a relayed path is valid.

## Is there a native Tailcat library for Node.js or Bun?

Yes. `tailcat-napi` loads native code in your process, not a CLI. Keep optional dependencies enabled. For a first check, run the matching pair of commands in your project:

**Node.js**

```sh
npm install tailcat-napi
node -e "console.log(require('tailcat-napi').Identity.generate().publicKey.length)"
```

**Bun**

```sh
bun add tailcat-napi
bun -e "console.log(require('tailcat-napi').Identity.generate().publicKey.length)"
```

Expect `32`, the public key length, not a private key. For a JSON request and reply use [the TypeScript example](https://github.com/rcanoff/tailcat-rust/tree/main/node#example). Don't send JSON to the Rust ping server: transport compatibility doesn't define message framing.

## Try Node.js or Bun against Rust

Save this as `ping.mjs` alongside the installed package in a fresh private directory on macOS or Linux. Put a trusted DERP region in `region.json`. Run `node ping.mjs` or `bun ping.mjs`. Transfer only `client.pub` to the Rust server over an authenticated channel. Run the Rust `server` example with the same region file, not `--public-map`. Return `invitation.tc` through a confidential authenticated channel, then press Enter within two minutes. Remove the private files afterwards.

```js
import { readFile, writeFile } from 'node:fs/promises';
import { createInterface } from 'node:readline/promises';
import { addAbortSignal } from 'node:stream';
import { Client, Identity } from 'tailcat-napi';

const identity = Identity.generate();
const region = await readFile('region.json', 'utf8');
await writeFile('client.pub', identity.publicKey, { flag: 'wx', mode: 0o600 });
const prompt = createInterface({ input: process.stdin, output: process.stdout });
try {
  await prompt.question('Press Enter after securely receiving invitation.tc ');
} finally {
  prompt.close();
}
const invitation = (await readFile('invitation.tc', 'utf8')).trim();
const signal = AbortSignal.timeout(30000);
const client = await Client.connect(invitation, { identity, region, signal });
try {
  const stream = addAbortSignal(signal, await client.dial(4433, { signal }));
  const expected = Buffer.from('pong\n');
  let received = 0;
  stream.end('ping\n');
  for await (const chunk of stream) {
    if (!expected.subarray(received, received + chunk.length).equals(chunk)) {
      throw new Error('Unexpected reply');
    }
    received += chunk.length;
  }
  if (received !== expected.length) throw new Error('Short reply');
  await client.drain(5000);
  console.log('Verified pong and EOF');
} finally {
  await client.close();
}
```

## How can my iPhone app securely connect to my desktop without a VPN?

Use the [Swift client](ios.md) with a Rust, Node.js or Bun server. Enroll the device public key, then issue a PSK invitation using a map region ID. With the Rust server example, use `--public-map`, not a region file. Require mutual TLS on the accepted stream. On iOS, forward port 4433 and connect to the assigned loopback port using the service's DNS name for TLS verification. The plaintext ping server is **not** an mTLS service.

## How do I pair a Node.js or Bun server with a Swift client?

**Omit `region` from `Server.start` and `relayMapURL` from `TailcatClient.connect`** to use the default public map on both sides. Passing `region` embeds relay destinations in the invitation. Swift rejects those with `.unapprovedRelay`, even if you supply a trusted map URL. Restart the server without `region` and issue a new invitation.

Start with a persistent server `identity` and the 32 raw public bytes from the [enrolled Swift device](ios.md), authenticated during pairing. Pass an `AbortSignal` with a startup deadline.

```js
import { Server } from 'tailcat-napi';

export async function listenForSwift(identity, devicePublicKey, signal) {
  const server = await Server.start({ identity, signal });
  try {
    await server.allow(devicePublicKey);
    const listener = await server.listen(4433);
    return { server, listener, invitation: server.address() };
  } catch (error) {
    await server.close();
    throw error;
  }
}
```

1. Deliver `invitation` privately over an authenticated channel. Never log it. Keep the server and listener alive. After every Node.js or Bun server restart, send the new invitation and replace the saved copy on the device. Reusing the server identity does not preserve the PSK.
2. In Swift, use the [service forwarding example](ios.md) with the enrolled private key. `client.forward(port: 4433)` targets the server's virtual port. Connect the app to `127.0.0.1` on `tunnel.port`, not necessarily 4433.
3. Terminate mutual TLS on each stream from `await listener.accept({ signal })` using a fresh accept deadline. Verify and authorize the app's client certificate. Other local processes can reach the forwarded port, so peer admission alone is not enough. Close the listener and server when finished.

## How do I embed encrypted peer-to-peer networking without a daemon?

```text
Client app  ── encrypted TCP via DERP relay ──  Server app
     └──── authenticated direct UDP path ──────┘
               when reachable
```

A relay introduces the peers and carries WireGuard packets. After authentication, peers can switch to direct UDP. If the route goes stale, traffic can return to the relay. Both sides need outbound access. Relay operators can see connection metadata.

For a sync worker, acknowledge each batch in your own protocol. For a remote desktop companion, authorize each requested operation against the enrolled identity. Revocation cuts off local streams, not completed operations.

## Is there a Rust implementation compatible with Tailscale's Tailcat?

| Project | Choose it for |
| --- | --- |
| [Go Tailcat](https://github.com/tailscale/tailcat/tree/v0.8.0) | The upstream protocol reference and Go CLI |
| [tailcat-rs](https://github.com/spullara/tailcat-rs) | The separate `tailcat` crate with CLI tools |
| [tailcat-rust](https://github.com/rcanoff/tailcat-rust) | An embedded Tokio transport with Swift and native JS bindings, tested against Go v0.8.0 classic TCP |

For reproducible measurements install Go and the pinned Rust toolchain, then run `cargo bench --locked --bench transport` from the repository root. Compare the same revision, machine, path and buffer size. The [historical comparison](https://github.com/rcanoff/tailcat-rust#compatibility-and-measurements) predates configurable buffers; the current harness does not rebuild the older port.

## Troubleshooting

- **Connected but can't dial?** Relay registration is not admission. Check the enrolled key, PSK, listening port and server capacity.
- **Only relayed?** Check outbound UDP and proxy settings. A direct path isn't guaranteed.
- **Invitation refused?** Swift requires a map ID. A JS client using an embedded region must independently trust the same relays. Hybrid addresses are unsupported.
- **Timed out after sending?** Check application acknowledgement before retrying. Draining is not proof of delivery.

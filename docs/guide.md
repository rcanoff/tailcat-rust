# How do I run a Tailcat service behind NAT?

Run the Tailcat server inside your Rust, Node.js or Bun app. Both peers need outbound access to a DERP relay. You don't need to forward a port on your router or run a separate daemon.

1. Verify the Tailcat client's 32-byte public key over an authenticated channel. Allow only that key on the server.
2. Listen on a virtual TCP port such as `4433`. This does not open port `4433` on the host. Once the listener is ready, send the invitation privately over an authenticated channel. It contains a preshared key.
3. Connect the client with the invitation and dial the same virtual port. Accept the stream in your app and authorize each request.

For a [Swift client](ios.md), issue an invitation with a relay map region ID. Forward the virtual port to loopback and require mutual TLS between the app and the service.

## How do I connect two Rust applications behind NAT?

Follow [Your first connection](first-connection.md) to pair two private working directories and verify `ping`, `pong` and EOF. For a service in your own process, use the [Tokio listener and client](rust.md#embed-the-library).

## Is there a native Tailcat library for Node.js or Bun?

Yes. `tailcat-napi` runs inside your app. Check the native add-on with [Node.js](node.md) or [Bun](bun.md), then use the [TypeScript example](javascript.md#example) to serve JSON requests.

## Try Node.js or Bun against Rust

Follow [Connect Node.js and Rust without port forwarding or a VPN](node-rust-p2p.md) to run both apps, or use the [Bun-compatible client](interop.md#try-nodejs-or-bun-against-rust) with the Rust `server` example. Both processes must agree on message framing.

## How can my iPhone app securely connect to my desktop without a VPN?

Follow the [iPhone and desktop walkthrough](iphone.md) or run the [Ollama chat example for SwiftUI and Node.js](iphone-ollama.md). Use a map-based invitation and require mutual TLS over the forwarded connection. A plaintext ping server is not a mutual TLS service.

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

See [how it works](how-it-works.md) and [direct connections and relay fallback](relays.md). Both endpoints run inside your applications.

## Is there a Rust implementation compatible with Tailscale's Tailcat?

Yes. See the [runtime and protocol comparison](compatibility.md) for Go interoperability, supported targets and limitations.

## Troubleshooting

If registration succeeds but a dial fails, check the enrolled key, current invitation, listening port and free connection slots. Use the [troubleshooting guide](troubleshooting.md) to narrow down relay, package and stream failures.

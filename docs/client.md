# Build a Tailcat client

A Tailcat client needs a persistent identity, a private invitation from the intended server and the virtual port of the service. Start with one request and a reply that you can verify.

## Pair once

1. Generate a client identity and store its private key in secure storage. Send only the 32-byte public key to the service over an authenticated channel.
2. Ask the service to [allow the key and start listening](guide.md). Receive its invitation over a confidential, authenticated channel. Never put it in a command line or log.
3. Check the invitation against the server you intended to pair with. Do not trust relay destinations just because they arrived in an invitation.

## Open a stream

| Runtime | Establish a session | Open the service |
| --- | --- | --- |
| [Rust](rust.md#embed-the-library) | `Client::connect` | `client.dial(4433).await` |
| [Node.js](node.md) or [Bun](bun.md) | `Client.connect` | `await client.dial(4433, { signal })` |
| [Swift](ios.md#forward-one-service) | `TailcatClient.connect` | `client.forward(port: 4433)` and a mutual TLS request to the assigned loopback port |

Use the enrolled identity, not a new identity on every launch. On Swift, use a map-based invitation and keep the tunnel alive. A successful forward means the local listener started, not that the service replied.

## Verify delivery

Set deadlines for connecting, dialing and exchanging data. Frame your messages: a single read may return only part of a reply. If your protocol uses EOF, finish writing without closing the reading half. Check the entire reply before closing the session.

For working code, try [Node.js or Bun against Rust](interop.md) or the [two JavaScript peers](javascript.md#example). The examples use different message formats.

# What is Tailcat?

Tailcat lets two applications exchange bytes over an encrypted TCP stream, even when neither machine accepts incoming connections from the internet.

These embeddable libraries are an independent implementation of the classic TCP transport in [Go Tailcat v0.8.0](https://github.com/tailscale/tailcat/tree/v0.8.0). This project is not affiliated with or endorsed by Tailscale.

## A service, not a whole network

Imagine a photo app on your phone requesting a thumbnail from your desktop. The desktop app accepts connections on a **virtual port**. Only paired devices should be able to open a stream. The desktop still checks whether this device can read this photo. No other desktop services become available.

For this setup, use the [Swift client](ios.md) on the phone and a [Rust](rust.md), [Node.js](node.md) or [Bun](bun.md) service on the desktop. For two background workers, any of the latter three can take either role.

## What the library handles

- Authenticating the peer and encrypting traffic between endpoints.
- Reaching the other app through a relay and trying a direct UDP path when possible.
- Presenting a TCP byte stream, or on Swift, forwarding a local port to the stream.

## What your app handles

Your app decides which peers to trust, exchanges pairing information, frames messages and authorizes requests. A successful connection does not confirm that an operation completed. Design an application reply for that.

This is not a Tailscale client, subnet router, command-line tool or hosted service. See [compatibility](compatibility.md) for the differences between projects, or [install a library](installation.md) to start building.

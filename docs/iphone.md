# Connect an iPhone to a desktop

Suppose a Swift app on your iPhone needs to fetch a document from your Mac. Embed a Tailcat server in the desktop app and expose only the document service. The phone needs no VPN profile, and the desktop does not need an inbound internet port.

For a working example with streaming and mutual TLS, [chat with Ollama on your Mac from an iPhone](iphone-ollama.md).

## Prepare the desktop

1. Run the [Swift enrollment step](ios.md#pair-the-device-once). Store the phone's private key in Keychain and verify its public key on the desktop.
2. Allow that public key and listen on virtual port `4433`. Use a [Rust server](rust.md#embed-the-library) with a map region ID or the [Node.js and Bun setup for Swift](guide.md#how-do-i-pair-a-nodejs-or-bun-server-with-a-swift-client). Do not embed relay addresses.
3. Deliver the PSK invitation privately. Configure the service to verify the app's client certificate and authorize which documents it can read. The plaintext ping example is not a mutual TLS service.

## Connect from the phone

Use the [Swift forwarding example](ios.md#forward-one-service). Connect the app to `127.0.0.1` on `tunnel.port`, which is assigned locally. The forwarding target is the desktop's virtual port `4433`.

**Verify the desktop's service DNS name, not the loopback address.** Other processes can reach a local listener. Use mutual TLS all the way to the service and keep the tunnel alive until you have read the complete document.

## When the phone changes networks

Notify `TailcatClient.networkChanged()` when switching from Wi-Fi to cellular. A request may be interrupted. Check whether it completed before repeating a change on the desktop. After a Node.js or Bun server restarts, replace its saved invitation even when the server key is unchanged.

# Connect a Swift Tailcat client to a private service

Use `Tailcat` on iOS or macOS to reach a [Tailcat service](guide.md) running in a Rust, Node.js or Bun app. The Swift client forwards a local TCP port to the paired service. Require mutual TLS over that connection because other local processes can reach the port.

The Swift package includes the Rust transport in a signed XCFramework. Your app and its CI need Swift 6, not Rust or CMake.

Start with the [SwiftUI app that streams replies from Ollama on a Mac](iphone-ollama.md), or add Tailcat to your own project below.

## Add the package

In Xcode, choose **File > Add Package Dependencies**, enter `https://github.com/rcanoff/tailcat-rust.git` and add **Tailcat** to the app target. Choose a [published release](https://github.com/rcanoff/tailcat-rust/releases) starting at `0.2.0` with `CTailcat.xcframework.zip` attached. A branch or a tag without the asset cannot supply that binary.

Alternatively, use these `Package.swift` fragments once the matching release is published:

```text
// Package dependencies
.package(url: "https://github.com/rcanoff/tailcat-rust.git", exact: "0.2.2")

// App target dependencies
.product(name: "Tailcat", package: "tailcat-rust", condition: .when(platforms: [.iOS, .macOS]))
```

Target iOS 16 or macOS 13 or later. The binary supports iOS devices, iOS Simulator and both Mac architectures. watchOS is unsupported. Keep the conditional dependency for shared targets and guard imports and calls with `#if canImport(Tailcat)`. SwiftPM verifies the ZIP checksum and links the static library. Don't embed the XCFramework manually or link `CTailcat`. Keep the package's license resource bundle.

## Pair the device once

Create an identity only when enrolling a device. Pass a Keychain writer that stores the raw 32-byte private key before returning the public key for registration. Reuse the stored key across launches. A locked Keychain is not a reason to generate a replacement.

```swift
import Foundation
import Tailcat

func enrollDevice(savePrivateKey: (Data) throws -> Void) throws -> Data {
  let identity = try TailcatClient.makeIdentity()
  try savePrivateKey(identity.privateKey)
  return identity.publicKey
}
```

Register only those 32 public bytes with the server over an authenticated channel:

- **Rust:** Follow the [server example](../README.md#embed-the-library) to restrict admission to that key. Encode the invitation with `server.address().encode()`.
- **Node.js or Bun:** Follow the [pairing guide](guide.md). Omit `region` from `Server.start({ identity, signal })`, await `server.allow(devicePublicKey)` and `server.listen(4433)`, then use `server.address()` directly.

Send the invitation over a confidential, authenticated channel. Store it in the Keychain and replace it after every Node.js or Bun server restart, even if the server identity is unchanged. Never put either secret in logs, source, command arguments or issue reports.

`try TailcatClient.validate(invitation)` checks syntax and invitation policy offline, not identity or reachability. Use a **PSK invitation with a relay map region ID**. If validation throws `.unapprovedRelay`, the invitation embeds relay destinations. Request a new map-based invitation; changing `relayMapURL` cannot fix the old one.

Omit `relayMapURL` for the public map. The Node.js and Bun server API has no custom map URL. The Rust command-line examples use a map ID with `--public-map`, not with a region file. For a Rust server configured with a private map, supply the matching trusted HTTPS URL from app configuration, never from the invitation.

## Forward one service

**Require end-to-end mutual TLS.** Other local processes can connect to the listener using your Tailcat session. Configure your app's TLS client to present its own client certificate and verify the remote service's certificate chain and expected DNS name. Use that name for TLS server identification, not `127.0.0.1`. The service must verify and authorize the client certificate. Never disable trust checks to resolve a name mismatch.

Pass the app's configured mTLS operation below. It must connect to the supplied socket address and await the full exchange, including reading the response, before returning.

```swift
import Foundation
import Tailcat

func requestService(
  invitation: String,
  privateKey: Data,
  relayMapURL: URL? = nil,
  performMTLSRequest: (_ host: String, _ port: UInt16) async throws -> Data
) async throws -> Data {
  let client = try await TailcatClient.connect(
    invitation: invitation, privateKey: privateKey, relayMapURL: relayMapURL)
  let tunnel = try client.forward(port: 4433)
  defer { withExtendedLifetime(tunnel) {} }
  return try await performMTLSRequest("127.0.0.1", tunnel.port)
}
```

`4433` is the remote service port. `tunnel.port` is assigned locally. Each accepted connection triggers a remote dial, so `forward` succeeding proves only that the listener started. Dial or stream failures can surface as EOF or socket errors in your client.

Keep one `TailcatClient` per active pairing. Releasing the last client and tunnel between requests repeats relay setup and peer discovery on the next `connect`. For repeated requests to one service, reuse the tunnel and your `URLSession` so HTTP can reuse its connection too.

The tunnel retains its client. Releasing the last tunnel reference stops that listener and its active streams. Finish requests before releasing it. On disconnection, release any separately held clients as well.

## Handle failures and network changes

- Cancel the task awaiting `connect` to stop setup. Handle `CancellationError` separately from `TailcatError`. After setup, cancel requests through your own client.
- On wake or a route change, call `TailcatClient.networkChanged()` once for all active sessions. It schedules recovery, not a guarantee of delivery. Setup has a 45-second limit. Transport recovery has a separate 60-second limit, and interrupted streams can fail sooner.
- `.timedOut`, `.relayUnavailable`, `.networkUnavailable` or a dropped socket do not prove revocation. Keep pairing credentials unless the trusted pairing authority confirms revocation. Reconnect with bounded backoff. Tailcat never replays requests. Check the outcome before retrying an operation with side effects.
- `.invalidKey` can mean the same identity is active with a different invitation or map. Release the conflicting session before switching. Identical settings share a session. The process allows 16 sessions, each with eight listeners and 16 concurrent forwarded streams across all listeners (128 KiB per TCP buffer). Session or listener exhaustion can throw `.capacity`; excess local connections close. The server can impose a lower limit.
- For `.tls` on iOS, check the relay certificate and trusted map. Since Rust crate `0.1.1`, relay TLS uses Mozilla roots bundled via `webpki-roots` because iOS has no standard filesystem CA bundle. Don't set `SSL_CERT_FILE` or disable verification. Update the package and rebuild to pick up refreshed roots. Service mTLS is independent of relay trust.

## Troubleshoot package resolution

For a missing asset or checksum mismatch, check the release tag, ZIP and `CTailcat.xcframework.zip.sha256` against the tagged `Package.swift`. Don't override the checksum or build Rust in app CI. Report mismatches without secrets.

Working on the SDK itself? Follow the [source checkout instructions](../CONTRIBUTING.md#apple-client) for `just apple-check`. [Release preparation](../CONTRIBUTING.md#publishing) pins the exact signed ZIP before tagging. Repacking or signing it again changes the checksum.

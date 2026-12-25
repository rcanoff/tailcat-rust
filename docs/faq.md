# Frequently asked questions

## Do I need a VPN or a Tailscale account?

No. These libraries connect applications. They do not join a tailnet or route all traffic on the device. Both peers need outbound access to a suitable relay.

## Can I expose an existing localhost service?

A Tailcat listener accepts streams in your application. It does not automatically publish a host port. Your app must handle each authorized stream or bridge it to the intended service. The [Swift client](ios.md) provides loopback forwarding on the client side.

## Is the connection always direct?

No. A [relay](relays.md) carries encrypted packets while the peers try to establish a direct UDP path. The relay can see connection metadata. If a direct route fails, traffic can return to the relay.

## Can a Node.js server talk to a Swift client?

Yes. Start with the [Swift pairing recipe](guide.md#how-do-i-pair-a-nodejs-or-bun-server-with-a-swift-client). Omit the server's `region`, enroll the device key and require mutual TLS over the forwarded connection.

## Can I use this in a browser?

No. `tailcat-napi` is a native add-on for Node.js and Bun. Import it in a supported server or desktop process, not in client-side JavaScript.

## Can I use my own relay?

Rust can use a trusted map or private region. Swift requires a map-based invitation. Node.js and Bun can use an explicit region with compatible peers but cannot configure a custom map URL for a Swift client. See [compatibility](compatibility.md).

## Which library version should I use?

Rust, Swift and npm are released separately. Check the [API references](api.md) and each package's release notes. The newest Rust tag is not necessarily a usable Swift release.

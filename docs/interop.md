# Connect different runtimes with Tailcat

The wire protocol carries bytes, not language-specific objects. Choose the same framing, virtual port and compatible relay settings before starting the two applications.

| Client | Service | Example |
| --- | --- | --- |
| Rust | Rust | [Two processes exchanging ping and pong](first-connection.md) |
| Node.js or Bun | Rust | [Node.js to Rust behind NAT](node-rust-p2p.md) includes both programs. |
| Node.js or Bun | Node.js or Bun | [One JSON message and a reply](javascript.md#example) |
| Swift | Rust, Node.js or Bun | [A private desktop service](iphone.md) with a map region ID and mutual TLS |

Do not send the JSON example to the ping server. Both use a valid TCP stream but expect different messages. The Swift client forwards a TCP port; it does not replace the application's TLS client.

## Try Node.js or Bun against Rust

Save [the Node.js client](node-rust-p2p.md#write-the-nodejs-client) as `ping.mjs` alongside the installed package in a fresh private directory on macOS or Linux. Put a trusted DERP region in `region.json`. Run `node ping.mjs` or `bun ping.mjs`. Transfer only `client.pub` to the Rust server over an authenticated channel. Run the Rust `server` example with the same region file, not `--public-map`. Return `invitation.tc` through a confidential authenticated channel, then press Enter within two minutes. Remove the private files afterwards.

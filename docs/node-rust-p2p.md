# Connect Node.js and Rust over P2P without port forwarding or a VPN

Suppose a Node.js app on your laptop needs to check whether a Rust service on your home computer is alive. Neither machine has a public IP address. You can open an encrypted peer-to-peer TCP stream from Node.js to Rust with [`tailcat-napi`](https://www.npmjs.com/package/tailcat-napi) and [`tailcat-rust`](https://crates.io/crates/tailcat-rust). Both run inside your apps. You don't need Go, the Tailcat CLI, a sidecar process or your own FFI bindings.

**A relay is required.** Both apps connect outbound to a DERP relay over TLS. After authentication they try a direct UDP path through NAT. If that fails, the relay continues to carry encrypted traffic. Port `4433` below is a virtual port inside the tunnel, not a port you open on your router.

## Set up the two apps

Start in two terminals on one machine, then [try different networks](#try-different-networks). Use macOS or Linux with [Node.js 22.14+](node.md) and [stable Rust 1.100.1+ and a C toolchain](installation.md#rust). Start outside any repository.

```sh
cargo new --bin --vcs none tailcat-demo
cd tailcat-demo
cargo add tailcat-rust@0.2.2 anyhow@1 serde_json@1
cargo add tokio@1 --features macros,rt,fs,net,time,io-util
npm install tailcat-napi@0.3.2
mkdir -m 700 pairing
```

The private `pairing` directory stands in for a secure file transfer between machines. Put one trusted DERP region in `pairing/region.json`: a JSON object with a `Nodes` array of TLS relays, not a whole map. Never take the relay settings from a peer's invitation.

If the [public relay service](https://tailscale.com/tailcat) permits your traffic, you can use `curl` and `jq` to select one region from the [Tailcat map](https://tailcat.dev/derpmap.json) instead. This example selects New York (`301`):

```sh
curl -fsS https://tailcat.dev/derpmap.json |
  jq -e '.Regions["301"]' > pairing/region.json
```

## Write the Rust server

Replace `src/main.rs` with the code below. The server admits only the client whose public key you give it. It writes the private invitation **after** it starts listening, accepts one request and exits.

```rust
use std::time::Duration;

use anyhow::{Result, ensure};
use tailcat_rust::{Admission, Path, PeerKey, Server, ServerConfig};
use tokio::{fs, io::{AsyncReadExt, AsyncWriteExt}, time::timeout};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    timeout(Duration::from_secs(120), serve()).await?
}

async fn serve() -> Result<()> {
    let public = fs::read("client.pub").await?;
    let key = PeerKey::from_bytes(public.as_slice().try_into()?)?;
    let region = serde_json::from_slice(&fs::read("region.json").await?)?;
    let server = Server::start(ServerConfig {
        admission: Admission::Only([key].into()),
        region: Some(region),
        ..Default::default()
    }).await?;
    let mut listener = server.listen(4433).await?;
    let mut file = fs::OpenOptions::new().write(true).create_new(true)
        .mode(0o600).open("invitation.tc").await?;
    file.write_all(server.address().encode().as_bytes()).await?;
    file.flush().await?;
    println!("Listening on virtual port 4433. Invitation ready.");

    let mut stream = listener.accept().await?;
    ensure!(stream.peer_key() == key, "Unexpected client");
    let mut request = Vec::new();
    (&mut stream).take(6).read_to_end(&mut request).await?;
    ensure!(request == b"ping\n", "Expected exactly one ping");
    stream.write_all(b"pong\n").await?;
    stream.shutdown().await?;
    server.drain_tcp(Duration::from_secs(5)).await?;
    match server.path(key) {
        Some(Path::Direct(_)) => println!("Reply sent; path=direct"),
        Some(Path::Relay) => println!("Reply sent; path=relay"),
        None => println!("Reply sent; peer disconnected"),
    }
    server.close().await?;
    Ok(())
}
```

Build it now, before starting the two-minute server deadline:

```sh
cargo build
```

## Write the Node.js client

Save this as `ping.mjs` next to `Cargo.toml`. The private key stays in memory. Keep the process running while the server reads `client.pub`.

```js
import { readFile, writeFile } from 'node:fs/promises';
import { createInterface } from 'node:readline/promises';
import { addAbortSignal } from 'node:stream';
import { Client, Identity } from 'tailcat-napi';

const region = await readFile('region.json', 'utf8');
const identity = Identity.generate();
await writeFile('client.pub', identity.publicKey, { flag: 'wx', mode: 0o600 });
const prompt = createInterface({
  input: process.stdin,
  output: process.stdout,
});
try {
  await prompt.question('Press Enter when invitation.tc is ready. ');
} finally {
  prompt.close();
}

const invitation = (await readFile('invitation.tc', 'utf8')).trim();
const signal = AbortSignal.timeout(30_000);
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
  if (received !== expected.length) throw new Error('Incomplete reply');
  await client.drain(5000);
  console.log('Verified pong and EOF');
} finally {
  await client.close();
}
```

## Run the exchange

Open both terminals in `tailcat-demo`. **Start Node.js first** so Rust has a public key to authorize.

**Terminal 1 — Node.js:**

```sh
(cd pairing && node ../ping.mjs)
```

**Terminal 2 — Rust:**

```sh
(cd pairing && ../target/debug/tailcat-demo)
```

When Rust prints `Invitation ready`, press Enter in terminal 1. Node.js should print `Verified pong and EOF`. Rust reports the last path it saw. Both `path=relay` and `path=direct` are valid; a short exchange can finish before a direct path is available.

Why does Node.js call `end()` before reading? It closes only the sending half. Rust reads up to six bytes so it can reject an extra byte after the five-byte `ping\n`. It needs EOF to know the request is complete. Node.js checks the entire reply, even if it arrives in pieces. A successful `connect()` alone doesn't prove the service is working.

After both programs exit, remove `pairing/client.pub` and `pairing/invitation.tc` before another run. Neither program overwrites an old pairing file. If the exchange stalls, check the [pairing and network diagnostics](troubleshooting.md).

## Try different networks

Keep `ping.mjs` and its npm dependencies on the client machine. Build the Rust program on the server machine. Give each its own private `pairing` directory and the same independently trusted `region.json`. Use the same commands with two extra steps:

1. After starting Node.js, transfer only `client.pub` to the server's `pairing` directory. Verify the sender of those 32 public bytes before starting Rust.
2. When Rust is listening, send `invitation.tc` back to the client's `pairing` directory over a confidential, authenticated channel. Press Enter before the two-minute deadline. The invitation contains a preshared key. Never paste it into a command, log or issue.

Delete the pairing files on both machines afterwards. For a long-running service, [persist the identities and authorize each operation](security.md). See the [Rust](rust.md) and [Node.js](node.md) guides for stream handling and shutdown.

## When is Tailcat the wrong fit?

- **No relay allowed, even during setup:** Tailcat needs DERP. A private relay changes who operates it, not whether one is needed. A [direct connection](relays.md) is never guaranteed.
- **JavaScript in a browser:** `tailcat-napi` is a native add-on for Node.js and Bun. For browser peers, consider WebRTC data channels.
- **Both apps already have a trusted route:** if the client can reach a secured HTTPS endpoint, a normal request may be all you need.

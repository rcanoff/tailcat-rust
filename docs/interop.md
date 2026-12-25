# Connect different runtimes with Tailcat

The wire protocol carries bytes, not language-specific objects. Choose the same framing, virtual port and compatible relay settings before starting the two applications.

| Client | Service | Example |
| --- | --- | --- |
| Rust | Rust | [Two processes exchanging ping and pong](first-connection.md) |
| Node.js or Bun | Rust | The `ping.mjs` recipe below uses one trusted region file. |
| Node.js or Bun | Node.js or Bun | [One JSON message and a reply](javascript.md#example) |
| Swift | Rust, Node.js or Bun | [A private desktop service](iphone.md) with a map region ID and mutual TLS |

Do not send the JSON example to the ping server. Both use a valid TCP stream but expect different messages. The Swift client forwards a TCP port; it does not replace the application's TLS client.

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

# tailcat-napi

Encrypted, authenticated TCP streams between Node.js, Bun and Rust applications, without a listening port on the Internet. A native add-on runs the Rust library [tailcat-rust](https://github.com/rcanoff/tailcat-rust), which is compatible with [Tailcat Go v0.8.0](https://github.com/tailscale/tailcat/tree/v0.8.0).

[Connect Node.js to a Rust server behind NAT](https://rcanoff.github.io/tailcat-rust/node-rust-p2p/) with no Go installation, separate CLI or VPN. The tutorial includes both programs and explains when traffic uses a relay.

## Install

```sh
npm install tailcat-napi
# or
bun add tailcat-napi
```

You need Node.js 22.14 or later, or Bun 1.4.2 or later, on one of these platforms:

| System | CPU | Installed and loaded in CI on |
| --- | --- | --- |
| macOS | arm64, x64 | macOS 26 |
| Linux with glibc 2.35 or later | arm64, x64 | Ubuntu 22.04 |
| Windows | x64 | Windows Server 2025 |

On Linux x64, CI also tests streams between the installed package and Go. The other platforms have no stream tests in CI.

Older glibc versions, Alpine Linux and other musl systems, browsers and edge runtimes are not supported.

The add-on for your platform is an optional dependency that is already compiled. You need no compiler, and no package runs an install script. Do not omit optional dependencies: without the add-on, loading the package fails with `ERR_TAILCAT_NATIVE_PACKAGE`. npm and Bun do not check the glibc version, so an older system can install the package but not load it.

TypeScript declarations are included. If your project doesn't already have the Node.js types, install them with `npm install -D @types/node` or `bun add -d @types/node`.

Import as an ES module:

```js
import { Client, Identity, Server } from 'tailcat-napi';
```

Or use CommonJS:

```js
const { Client, Identity, Server } = require('tailcat-napi');
```

## Example

This example pairs two JavaScript peers using an explicit relay region. The client sends one JSON message and the server answers it.

**Pairing with Swift?** Use the [Node.js or Bun server for Swift clients](https://rcanoff.github.io/tailcat-rust/guide/#how-do-i-pair-a-nodejs-or-bun-server-with-a-swift-client) instead. Omit `region` from `Server.start({ identity, signal })` for the default map. Swift rejects embedded relay addresses. Require mutual TLS on the forwarded service.

Both JavaScript peers can use this module:

```ts
import { readFile, writeFile } from 'node:fs/promises';
import { addAbortSignal } from 'node:stream';
import { Client, Identity, Server, validateInvitation, type TailcatStream } from 'tailcat-napi';

const port = 4433;
const maxMessageBytes = 64 * 1024;
const streamLimitMs = 30_000;
const drainMs = 5_000;

export interface Setup {
  identity: Identity;
  /** The relay region that you trust, from your own configuration. */
  region: string;
  /** Stops the server, or cancels the request. */
  signal: AbortSignal;
}

/** Loads an identity, or creates it on first use. The file holds a secret key. */
export async function loadIdentity(file: string): Promise<Identity> {
  try {
    return Identity.fromSecret(await readFile(file));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  const identity = Identity.generate();
  await writeFile(file, identity.exportSecret(), { flag: 'wx', mode: 0o600 });
  return identity;
}

/** Reads one message, up to the end of the peer's side. This side stays open for a reply. */
async function readMessage(stream: TailcatStream): Promise<string> {
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of stream.iterator({ destroyOnReturn: false })) {
    length += chunk.length;
    if (length > maxMessageBytes) throw new Error('The message is too long');
    chunks.push(chunk);
  }
  try {
    // A peer that gives up also ends the stream, but a JSON object that was cut off does not parse.
    const { text } = JSON.parse(Buffer.concat(chunks).toString());
    if (typeof text === 'string') return text;
  } catch {
    // Not passed on, because a JSON error can quote the message.
  }
  throw new Error('The message is invalid');
}

async function answer(stream: TailcatStream): Promise<void> {
  stream.on('error', (error: NodeJS.ErrnoException) => {
    console.error('stream failed:', error.code ?? 'invalid message');
  });
  // A peer that stops responding must not hold its stream forever.
  addAbortSignal(AbortSignal.timeout(streamLimitMs), stream);
  try {
    const name = await readMessage(stream);
    // `stream.peerKey` identifies the client. Check here what it is allowed to do.
    stream.end(JSON.stringify({ text: `Hello, ${name}` }));
  } catch (error) {
    stream.destroy(error as Error);
  }
}

/** Serves only the client with this key until `signal` aborts. `share` must send the invitation privately. */
export async function serve(
  setup: Setup,
  clientKey: Uint8Array,
  share: (invitation: string) => Promise<void>,
): Promise<void> {
  // Not `setup` itself: an extra `admission` property would replace the allowlist.
  const { identity, region, signal } = setup;
  const server = await Server.start({ identity, region, signal });
  try {
    await server.allow(clientKey);
    const listener = await server.listen(port);
    await share(server.address());
    try {
      for (;;) void answer(await listener.accept({ signal }));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ABORT_ERR') throw error;
    }
    // Take no new streams, and let the open ones finish.
    await listener.close();
    await server.drain(drainMs);
  } finally {
    await server.close();
  }
}

/** Sends a name and returns the server's answer. `serverKey` must not come from the invitation. */
export async function ask(
  setup: Setup,
  invitation: string,
  serverKey: Uint8Array,
  name: string,
): Promise<string> {
  if (!validateInvitation(invitation).equals(serverKey)) {
    throw new Error('The invitation is for another server');
  }
  const { identity, region, signal } = setup;
  const client = await Client.connect(invitation, { identity, region, signal });
  try {
    // `connect` only found the server. `dial` opens the authenticated stream.
    const stream = await client.dial(port, { signal });
    // Every stream needs an `error` listener. This error also reaches readMessage.
    stream.on('error', () => {});
    addAbortSignal(signal, stream);
    // Ends only this side. The answer can still arrive.
    stream.end(JSON.stringify({ text: name }));
    const text = await readMessage(stream);
    await client.drain(drainMs);
    return text;
  } finally {
    await client.close();
  }
}
```

To connect two machines:

1. Call `loadIdentity` on each machine and exchange the two `identity.publicKey` values, 32 bytes each. They are not secret, but verify who sent them. Whoever replaces a key in transit can take that machine's place.
2. Give both machines the same `region`: one Go DERP `Region` object as JSON text, such as `{"Nodes":[{"HostName":"relay.example.com"}]}`. Read it from your own configuration, never from an invitation.
3. Call `serve` with the client's public key. Send the invitation to the client over a private channel.
4. Call `ask` with the invitation and the server's public key. Pass a signal with a deadline, such as `AbortSignal.timeout(30_000)`.

## Security

- **An invitation is a secret.** It contains a pre-shared key (PSK). Keep invitations and exported identities out of logs, command lines and source control. File mode `0600` does not protect a file on Windows, so restrict its folder there.
- **Every server start creates a new invitation**, even with a saved identity. The server's public key stays the same, so clients can check it against the copy they already have.
- **Access is denied by default.** Only keys passed to `server.allow` can connect, unless you start the server with `admission: 'any'`. That admits everyone who holds the invitation.
- **`Client.connect` only confirms that the server answered through the relay.** It does not prove that the PSK matches or that a service is listening. Rely on the connection only after `dial` succeeds.
- **`server.revoke(key)`** ends the client's streams, discards their unread data and refuses new ones. Await it, because it can fail. It cannot take back data that was already delivered. It works on the server only: the client is not told, and its pending calls can wait about a minute before they fail.
- **Admission covers the connection, not each request.** Check what `stream.peerKey` may do before you act on a request, and validate all input.
- **An invitation cannot add a relay that you do not trust.** If it contains one that does not match `region`, `Client.connect` fails before it contacts that relay. There is no option to skip this check or the relay's TLS certificate check.
- Without `region`, both sides use the public relays in the [Tailcat map](https://tailcat.dev/derpmap.json). Relays cannot read your data but can see connection metadata.
- By default the peers also try a direct UDP path, which reveals their network addresses to each other. Use `udp: 'disabled'` for relay traffic only.
- Only classic PSK invitations work. Hybrid invitations and invitations without a PSK are rejected.

## Streams

A `TailcatStream` is a standard Node.js `Duplex` that carries bytes, not messages.

- **Errors:** add an `error` listener as soon as you have the stream. Without one, a lost connection or a revoked client ends your process.
- **Large transfers:** use `pipeline(source, stream)` from `node:stream/promises`, or stop writing when `write()` returns `false` and wait for `drain`. A peer that does not read slows down its sender instead of filling memory.
- **Replies:** `end()` closes only your sending side. A plain `for await` loop over the stream also destroys that side when it ends. Use `stream.iterator({ destroyOnReturn: false })` if you still have to reply.
- **End of data:** a peer that calls `destroy()` can look the same as one that finished. Use a format that shows whether a message is complete.
- **Cancellation:** the `signal` of `connect`, `start`, `dial` and `accept` stops only that call. Use `addAbortSignal` for the stream itself.
- **Delivery:** `client.drain()` and `server.drain()` wait until every stream has ended its sending side and sent its data. Call `end()` or `destroy()` on each stream first. They do not flush an open stream: `drain()` then fails with `ERR_TAILCAT_TIMED_OUT`, even if all its data was sent. Success does not confirm that the peer's application received the data. If you need that, have the peer reply after it has processed a complete message. After an error, the peer may or may not have acted on your request. Nothing is sent again automatically, so repeat a request only if handling it twice is safe.
- **Drain time:** the timeout covers the whole `drain()` call. Choose it for the most unsent data and the slowest connection you support, within your own shutdown deadline. The 5 seconds in the example are not a recommendation for large transfers. `ERR_TAILCAT_TIMED_OUT` does not prove that data was lost: the peer can have it all while its last acknowledgement is late or missing. A complete reply that you already read stays valid if a later `drain()` fails. Drain before `close()` on the receiving side too, so that its last acknowledgement can leave.
- **Limits:** an endpoint holds up to 32 streams, and a server accepts up to eight per client. If the server has no free place, `dial` fails with `ERR_TAILCAT_CONNECTION_REFUSED`, as it does when nothing listens. Finish or destroy every stream to free its place. If both sides destroy a stream at the same moment, its place can stay taken for about ten seconds. To avoid that, let one side end first.
- **Shutdown:** `close()` destroys unfinished local streams without an `error` event, and their pending writes fail. It can discard data that `write()`, `end()` or `pipeline()` already accepted. To finish sending, close the listener, end every stream and wait for `drain()` to succeed, as in the example. The endpoint tries to reset open connections so the peer can free its slots. If the reset never arrives, the peer can wait about a minute, so give pending calls a deadline.
- **Relay loss:** an endpoint that cannot reconnect to its relay within 60 seconds stops permanently. Its streams fail, later calls fail with `ERR_TAILCAT_CLOSED`, and `close()` can report the cause. Start a new client or server. A new server has a new invitation, which you must share again.

Call `networkChanged()` on the client or server after the device wakes or changes network.

## Errors

Errors from this package have a fixed `message` and a `code`, and never contain keys or invitations. Log the `code`. Other errors, such as those from `JSON.parse`, can quote private data.

| Code | Meaning |
| --- | --- |
| `ABORT_ERR` | Your signal cancelled the call. |
| `ERR_TAILCAT_DISCOVERY_FAILED` | The server did not answer. It may be offline, or it may not allow this client. |
| `ERR_TAILCAT_UNAPPROVED_RELAY` | The invitation's relay does not match `region`. |
| `ERR_TAILCAT_CONNECTION_REFUSED` | Nothing listens on that port, or the server has no free place for another stream. |
| `ERR_TAILCAT_PERMISSION_DENIED` | On the server only: this stream's client was revoked. |
| `ERR_TAILCAT_CAPACITY` | A limit on this side was reached, such as the number of streams. |
| `ERR_TAILCAT_RELAY_UNAVAILABLE` | The relay is unreachable or a relay write was interrupted during reconnection. From `close()`, this means the endpoint had already stopped after losing its relay. |
| `ERR_TAILCAT_CLOSED` | You closed the client, server or listener, or its endpoint stopped after it lost its relay. |
| `ERR_TAILCAT_IO` | The stream's connection was lost. |
| `ERR_TAILCAT_TIMED_OUT` | The call took too long. From `drain()`, a stream may still be open. |
| `ERR_TAILCAT_UNSUPPORTED_PLATFORM` | There is no add-on for this system, CPU or C library, such as musl on Alpine Linux. |
| `ERR_TAILCAT_NATIVE_PACKAGE` | The add-on is missing, has the wrong version or cannot load. On Linux, check for glibc 2.35 or later. Otherwise reinstall with optional dependencies. The error's `cause` can give the reason. |

## Security reports and license

Report vulnerabilities through the [private channel](https://github.com/rcanoff/tailcat-rust/security/advisories/new), not in a public issue.

BSD-3-Clause. The package includes the license and third-party notices. This project is not endorsed by Tailscale.

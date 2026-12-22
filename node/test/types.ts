// Compiled, never run: checks the published declarations as a strict consumer.
import type { Duplex } from 'node:stream';
import { Client, Identity, Listener, Server, TailcatStream, validateInvitation } from 'tailcat-napi';
import type { ClientOptions, ServerOptions } from 'tailcat-napi';

const identity: Identity = Identity.fromSecret(new Uint8Array(32));
const publicKey: Buffer = identity.publicKey;
const secret: Buffer = Identity.generate().exportSecret();
const serverKey: Buffer = validateInvitation('');
Identity.fromSecret(secret);
publicKey.equals(serverKey);

// @ts-expect-error The public key is read-only.
identity.publicKey = publicKey;
// @ts-expect-error Identities come only from the factories.
new Identity();
// @ts-expect-error A secret is bytes, not text.
Identity.fromSecret('');
// @ts-expect-error Other views would reinterpret the bytes.
Identity.fromSecret(new Uint16Array(16));
// @ts-expect-error An invitation is text.
validateInvitation(publicKey);

export async function endpoints(signal: AbortSignal): Promise<void> {
  const clientOptions: ClientOptions = { identity, region: '{}', udp: 'disabled', signal };
  const serverOptions: ServerOptions = { ...clientOptions, udp: 'auto', admission: 'any' };

  const server: Server = await Server.start(serverOptions);
  await Server.start();
  const invitation: string = server.address();
  const listener: Listener = await server.listen(0);
  const port: number = listener.port;
  const client: Client = await Client.connect(invitation, clientOptions);
  await Client.connect(invitation);
  const keys: Buffer[] = [server.publicKey, client.publicKey];
  const completions: Promise<void>[] = [
    server.allow(client.publicKey),
    server.revoke(new Uint8Array(32)),
    server.drain(port),
    server.networkChanged(),
    client.drain(1),
    client.networkChanged(),
    client.close(),
    listener.close(),
    server.close(),
  ];
  await Promise.all(completions);

  // @ts-expect-error Servers come only from start.
  new Server();
  // @ts-expect-error Clients come only from connect.
  new Client();
  // @ts-expect-error Listeners come only from listen.
  new Listener();
  // @ts-expect-error The server key is read-only.
  server.publicKey = keys[0]!;
  // @ts-expect-error The client key is read-only.
  client.publicKey = keys[0]!;
  // @ts-expect-error The assigned port is read-only.
  listener.port = 1;

  // @ts-expect-error Open admission has one exact spelling.
  await Server.start({ admission: 'Any' });
  // @ts-expect-error Null does not select a default.
  await Server.start({ admission: null });
  // @ts-expect-error A misspelled option must not leave UDP enabled.
  await Server.start({ upd: 'disabled' });
  // @ts-expect-error The UDP policy is not a flag.
  await Server.start({ udp: false });
  // @ts-expect-error A region is JSON text.
  await Server.start({ region: {} });
  // @ts-expect-error A secret is not an identity.
  await Server.start({ identity: secret });
  // @ts-expect-error An object with the same members is not an identity.
  await Server.start({ identity: { publicKey, exportSecret: () => secret } });
  // @ts-expect-error A controller is not its signal.
  await Server.start({ signal: new AbortController() });
  // @ts-expect-error A client needs an invitation.
  await Client.connect();
  // @ts-expect-error Admission belongs to the server.
  await Client.connect(invitation, { admission: 'any' });

  // @ts-expect-error A key is bytes, not text.
  await server.allow('');
  // @ts-expect-error Admission takes the public key, not the identity.
  await server.revoke(identity);
  // @ts-expect-error A port is a number.
  await server.listen('80');
  // @ts-expect-error A drain needs a deadline.
  await server.drain();
  // @ts-expect-error Only a server has an invitation.
  client.address();
}

export async function streams(client: Client, listener: Listener, signal: AbortSignal): Promise<void> {
  const dialed: TailcatStream = await client.dial(80, { signal });
  const accepted: TailcatStream = await listener.accept({ signal });
  await client.dial(80);
  await listener.accept();

  // Usable wherever Node expects a duplex stream.
  const legacy: NodeJS.ReadWriteStream = accepted;
  const duplex: Duplex = accepted.pipe(dialed);
  const peerKey: Buffer = accepted.peerKey;
  const writable: boolean = dialed.write(new Uint8Array(1), (error) => error?.message);
  dialed.end('text');
  for await (const chunk of duplex) peerKey.equals(chunk);
  accepted.destroy();

  // @ts-expect-error Streams come only from dial and accept.
  new TailcatStream();
  // @ts-expect-error The peer key is read-only.
  accepted.peerKey = peerKey;
  // @ts-expect-error Any other duplex stream has no authenticated peer.
  const unauthenticated: TailcatStream = duplex;

  // @ts-expect-error A dial needs a port.
  await client.dial();
  // @ts-expect-error A port is a number.
  await client.dial('80');
  // @ts-expect-error The signal is a named option.
  await client.dial(80, signal);
  // @ts-expect-error Null is not an absent signal.
  await client.dial(80, { signal: null });
  // @ts-expect-error A misspelled option must not be ignored.
  await client.dial(80, { sginal: signal });
  // @ts-expect-error The signal is a named option.
  await listener.accept(signal);
  // @ts-expect-error A controller is not its signal.
  await listener.accept({ signal: new AbortController() });
  // @ts-expect-error Endpoint options do not apply to a stream.
  await listener.accept({ udp: 'disabled' });
  // @ts-expect-error Only a listener accepts.
  await client.accept();
}

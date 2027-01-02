import {Identity, Client, Server, validateInvitation, type ClientOptions, type ServerOptions} from 'tailcat';

export async function exchange(region: string, signal: AbortSignal) {
    const identity = Identity.generate();
    const serverOptions: ServerOptions = {identity, region, signal};
    const server = await Server.start(serverOptions);
    const peer = Identity.fromSecret(Identity.generate().exportSecret());
    const options: ClientOptions = {identity:peer, region, signal};
    await server.allow(peer.publicKey);
    const listener = await server.listen(9031);
    const invitation = server.address();
    const key: Uint8Array = validateInvitation(invitation);
    if (!key.every((b,i) => server.publicKey[i] === b)) throw Error('mismatch');
    const client = await Client.connect(invitation, options);
    const [incoming, outgoing] = await Promise.all([listener.accept({signal}), client.dial(listener.port, {signal})]);
    const keys: Uint8Array[] = [incoming.peerKey, outgoing.peerKey, client.publicKey];
    await listener.close();
    await server.revoke(peer.publicKey);
    await client.close();
    await server.close();
    return keys;
}

import {init, Identity, validateInvitation, Client, Server, Listener, TailcatStream,
    fetchDerpMap, fastestRegion, AbortError, AdmissionError, HandshakeError, RelayError,
    StreamError, TimeoutError, InvalidInputError, WasmLoadError,
    type ClientOptions, type ServerOptions} from './index.mjs';

async function example(signal: AbortSignal, bytes: Uint8Array) {
    const wait = {signal, timeoutMs: 2000};
    await init();
    await init(bytes, wait);
    await init(new URL('./tailcat_bg.wasm', import.meta.url), wait);
    const region = await fastestRegion(await fetchDerpMap({...wait, url:'https://localhost/map'}), wait);
    const identity = Identity.generate();
    const copy = Identity.fromSecret(identity.exportSecret());
    const opts: ServerOptions = {region, identity, ...wait};
    const server = await Server.start(opts);
    await server.allow(copy.publicKey);
    const listener: Listener = await server.listen(80, wait);
    const offer = server.address();
    const clientOpts: ClientOptions = {expected:validateInvitation(offer), identity:copy, region, ...wait};
    const client = await Client.connect(offer, clientOpts);
    const [a,b]: TailcatStream[] = await Promise.all([listener.accept(wait), client.dial(listener.port, wait)]);
    const n: number = await a.write(b.peerKey, wait);
    const read: number = await b.read(new Uint8Array(n), wait);
    await a.finishWriting(wait);
    b.cancel();
    await b.close(wait);
    await server.revoke(client.publicKey);
    await listener.close(wait);
    await client.drain(1000, {signal});
    await server.drain(1000);
    await client.close(wait);
    await server.close(wait);
    await identity.close(wait);
    await copy.close(wait);
    return [read, server.publicKey, Listener, TailcatStream];
}
for (const ErrorClass of [AbortError, AdmissionError, HandshakeError, RelayError, StreamError, TimeoutError, InvalidInputError, WasmLoadError]) {
    example(new AbortController().signal, new Uint8Array()).catch((e: unknown) => e instanceof ErrorClass && e.code);
}
// @ts-expect-error no UDP transport
Client.connect('', {udp:'disabled'});
// @ts-expect-error listed peers only
Server.start({admission:'any'});

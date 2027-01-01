import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const entry = () => import('./target/bundle/index.mjs');
const bytes = () => readFile(new URL('./target/bundle/tailcat_bg.wasm', import.meta.url));
const options = {region: JSON.stringify({RegionID:1, Nodes:[{HostName:'localhost'}]})};

test('a timed-out URL load releases the request and permits retry', async t => {
    const {init, TimeoutError} = await import('./target/bundle/index.mjs?timeout');
    let request;
    t.mock.method(globalThis, 'fetch', (_, options) => new Promise((_, reject) => {
        request = options?.signal;
        request?.addEventListener('abort', () => reject(Error('aborted')));
    }));
    await assert.rejects(init(new URL('https://localhost/module'), {timeoutMs:10}), TimeoutError);
    assert.equal(request?.aborted, true);
});

test('loader rejects malformed bytes safely and retries with application bytes', async () => {
    const {init, WasmLoadError} = await entry();
    await assert.rejects(init(new Uint8Array(4)), e => e instanceof WasmLoadError && e.code === 'ERR_TAILCAT_INTERNAL');
    await init(await bytes());
});

test('identity snapshots, fresh invitations and independent expected pin', async t => {
    const {init, Identity, Server, Client, validateInvitation, InvalidInputError} = await entry();
    await init(await bytes());
    const id = Identity.generate();
    const secret = id.exportSecret();
    const copy = Identity.fromSecret(secret);
    t.after(async () => { await id.close(); await copy.close(); });
    assert.ok(secret.every((b,i) => b === id.exportSecret()[i]));
    secret.fill(0);
    assert.ok(copy.publicKey.every((b,i) => b === id.publicKey[i]));
    const issue = async () => {
        const server = await Server.start({...options, identity:id});
        try { return server.address(); } finally { await server.close(); }
    };
    const offer = await issue();
    assert.ok(offer !== await issue());
    assert.ok(validateInvitation(offer).every((b,i) => b === id.publicKey[i]));
    const socket = t.mock.method(globalThis, 'WebSocket', function () { throw Error('contact'); });
    await assert.rejects(Client.connect(offer, {...options, expected:new Uint8Array(32)}),
        e => e instanceof InvalidInputError && e.code === 'ERR_TAILCAT_INVALID_KEY');
    assert.equal(socket.mock.callCount(), 0);
});

test('typed errors never echo input and approval is mandatory', async () => {
    const {init, Server, InvalidInputError, validateInvitation, AbortError} = await entry();
    await init(await bytes());
    assert.throws(() => validateInvitation('private-input'), e => e instanceof InvalidInputError &&
        e.code === 'ERR_TAILCAT_INVALID_ADDRESS' && !e.message.includes('private-input') && !('cause' in e));
    for (const opts of [{}, {...options, udp:'auto'}, {...options, admission:'any'}]) {
        await assert.rejects(Server.start(opts), e => e instanceof InvalidInputError && e.code === 'ERR_TAILCAT_INVALID_OPTIONS');
    }
    await assert.rejects(Server.start({...options, signal:AbortSignal.abort('private')}),
        e => e instanceof AbortError && e.code === 'ABORT_ERR');
});

test('stage and code distinguish protocol, peer and stream failures', async () => {
    const {failure, RelayError, HandshakeError, StreamError, AdmissionError} = await import('./target/bundle/errors.mjs');
    for (const [tag, Stage, suffix] of [
        ['protocol', RelayError, 'RELAY_UNAVAILABLE'], ['auth', RelayError, 'RELAY_UNAVAILABLE'],
        ['denied', AdmissionError, 'PERMISSION_DENIED'], ['reset', HandshakeError, 'CONNECTION_REFUSED'],
        ['tunnel', HandshakeError, 'DISCOVERY_FAILED'], ['deadline', HandshakeError, 'TIMED_OUT'],
        ['interrupted', StreamError, 'IO'], ['capacity', StreamError, 'CAPACITY'],
        ['finished', StreamError, 'CLOSED'], ['busy', StreamError, 'CAPACITY'],
    ]) {
        const error = failure(tag, Stage);
        assert.ok(error instanceof Stage, tag);
        assert.equal(error.code, `ERR_TAILCAT_${suffix}`);
    }
});

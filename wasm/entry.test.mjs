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
    await assert.rejects(init(new URL('https://localhost/module'), {timeoutMs:10}),
        e => e instanceof TimeoutError && e.code === 'ERR_TAILCAT_TIMED_OUT');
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

test('foreign option errors never escape the entry', async t => {
    const {init, Identity, Server, Client, fetchDerpMap, fastestRegion, InvalidInputError} = await entry();
    await init(await bytes());
    const identity = Identity.generate();
    const server = await Server.start(options);
    await server.allow(identity.publicKey);
    t.after(async () => { await server.close(); await identity.close(); });
    t.mock.method(globalThis, 'fetch', async () => { throw Error('unexpected contact'); });
    for (const [name, call, field = 'signal'] of [
        ['init', o => init(undefined, o)], ['connect', o => Client.connect('', o), 'expected'],
        ['start', o => Server.start(o), 'region'], ['listen', o => server.listen(80, o)],
        ['drain', o => server.drain(10, o)], ['close', o => server.close(o)],
        ['identity close', o => identity.close(o)], ['map', fetchDerpMap, 'url'],
        ['fastest', o => fastestRegion([], o)],
    ]) {
        await t.test(name, async () => {
            const signal = new AbortController().signal;
            const revoked = Proxy.revocable(signal, {});
            revoked.revoke();
            for (const input of [{get [field]() { throw 'foreign'; }},
                {get signal() { throw Error('foreign'); }},
                {signal:new Proxy(signal, {get() { throw Error('foreign'); }})}, {signal:revoked.proxy},
                ...(name === 'drain' ? [] : [{get timeoutMs() { throw Error('foreign'); }}]), null, 42]) {
                await assert.rejects(call(input), e => e instanceof InvalidInputError &&
                    e.code === 'ERR_TAILCAT_INVALID_OPTIONS' && e.message === 'invalid options' && !('cause' in e));
            }
        });
    }
});

test('key snapshot ignores overrides and refuses proxies before contact', async t => {
    const {init, Server, Client, InvalidInputError, AbortError} = await entry();
    await init(await bytes());
    const server = await Server.start(options);
    t.after(() => server.close());
    const offer = server.address();
    const socket = t.mock.method(globalThis, 'WebSocket', function () { throw Error('contact'); });
    const expected = server.publicKey;
    const controller = new AbortController();
    expected.some = () => { controller.abort(); return true; };
    const connect = extra => Client.connect(offer, {...options, signal:controller.signal, ...extra});
    await assert.rejects(connect({expected:new Proxy(expected, {get() { throw Error('foreign'); }})}),
        e => e instanceof InvalidInputError && e.code === 'ERR_TAILCAT_INVALID_OPTIONS');
    await assert.rejects(Client.connect(offer, {...options, signal:controller.signal,
        get expected() { controller.abort(); return expected; }}), AbortError);
    assert.equal(socket.mock.callCount(), 0);
});

test('validation never invokes an aborting key method', async t => {
    const {init, Server, Client, InvalidInputError} = await entry();
    await init(await bytes());
    const server = await Server.start(options);
    t.after(() => server.close());
    const expected = new Uint8Array(32);
    const controller = new AbortController();
    expected.some = () => { controller.abort(); return true; };
    const socket = t.mock.method(globalThis, 'WebSocket', function () { throw Error('contact'); });
    await assert.rejects(Client.connect(server.address(), {...options, expected, signal:controller.signal}), InvalidInputError);
    assert.equal(controller.signal.aborted, false);
    assert.equal(socket.mock.callCount(), 0);
});

test('byte inputs refuse proxies with typed errors', async t => {
    const {init, Identity, Server, InvalidInputError} = await entry();
    const hostile = target => new Proxy(target, {
        get() { throw Error('foreign'); }, getPrototypeOf() { throw Error('foreign'); },
    });
    const refused = e => e instanceof InvalidInputError && e.code === 'ERR_TAILCAT_INVALID_OPTIONS';
    await assert.rejects(init(hostile(new ArrayBuffer(8))), refused);
    await assert.rejects(init(hostile(new Uint8Array(8))), refused);
    await init(await bytes());
    const server = await Server.start(options);
    t.after(() => server.close());
    const key = hostile(new Uint8Array(32).fill(1));
    assert.throws(() => Identity.fromSecret(key), refused);
    await assert.rejects(server.allow(key), refused);
    await assert.rejects(server.revoke(key), refused);
});

test('inputs are validated before the signal, and the signal before any contact', async t => {
    const {init, Identity, Server, Client, fetchDerpMap, fastestRegion, InvalidInputError, AbortError} = await entry();
    await init(await bytes());
    const identity = Identity.generate();
    const server = await Server.start(options);
    await server.allow(identity.publicKey);
    t.after(async () => { await server.close(); await identity.close(); });
    const socket = t.mock.method(globalThis, 'WebSocket', function () { throw Error('contact'); });
    const fetch = t.mock.method(globalThis, 'fetch', async () => { throw Error('contact'); });
    const signal = AbortSignal.abort();
    const offer = server.address();
    for (const [name, invalid, valid] of [
        ['connect offer', () => Client.connect('tc', {...options, signal}), () => Client.connect(offer, {...options, signal})],
        ['connect pin', () => Client.connect(offer, {...options, signal, expected:new Uint8Array(32).fill(1)})],
        ['connect budget', () => Client.connect(offer, {...options, signal, budget:0})],
        ['start', () => Server.start({...options, signal, region:'x'}), () => Server.start({...options, signal})],
        ['listen', () => server.listen(0, {signal}), () => server.listen(80, {signal})],
        ['listen timeout', () => server.listen(80, {signal, timeoutMs:0})],
    ]) {
        await assert.rejects(invalid(), InvalidInputError, name);
        if (valid) await assert.rejects(valid(), AbortError, name);
    }
    for (const [invalid, valid] of [
        [() => fetchDerpMap({signal, url:'http://localhost/'}), () => fetchDerpMap({signal, url:'https://localhost/'})],
        [() => fastestRegion(['x'], {signal}), () => fastestRegion([options.region], {signal})],
    ]) {
        await assert.rejects(invalid(), e => e.code === 'ERR_TAILCAT_MAP_UNAVAILABLE');
        await assert.rejects(valid(), AbortError);
    }
    assert.equal(socket.mock.callCount(), 0);
    assert.equal(fetch.mock.callCount(), 0);
});

test('closing the server while listen reads its options prevents contact', async t => {
    const {init, Identity, Server} = await entry();
    await init(await bytes());
    const identity = Identity.generate();
    const server = await Server.start({...options, identity});
    await server.allow(identity.publicKey);
    const socket = t.mock.method(globalThis, 'WebSocket', function () { throw Error('contact'); });
    await assert.rejects(server.listen(80, {get signal() { server.close(); }}), e => e.code === 'ERR_TAILCAT_CLOSED');
    assert.equal(socket.mock.callCount(), 0);
    await identity.close();
});

// Node reads its signal state through a symbol property, so a Proxy can pass the
// first check and throw later. No such moment may leave a call pending or a socket open.
test('a signal that turns hostile leaves no open socket or pending call', async t => {
    const {init, Server, Client} = await entry();
    await init(await bytes());
    const server = await Server.start(options);
    t.after(() => server.close());
    const offer = server.address();
    const sockets = [];
    const original = globalThis.WebSocket;
    t.after(() => { globalThis.WebSocket = original; });
    globalThis.WebSocket = function () {
        this.close = () => { this.closed = true; this.onclose?.(); };
        sockets.push(this);
    };
    const pending = Symbol();
    let completed = false;
    for (let allowed = 0; !completed; allowed++) {
        assert.ok(allowed < 100);
        let reads = 0;
        const signal = new Proxy(new AbortController().signal, {get(target, name) {
            if (reads++ >= allowed) throw Error('foreign');
            const value = Reflect.get(target, name);
            return typeof value === 'function' ? value.bind(target) : value;
        }});
        const before = sockets.length;
        const call = Client.connect(offer, {...options, signal, timeoutMs:20})
            .then(() => { throw Error('connected'); }, error => error);
        const error = await Promise.race([call, new Promise(resolve => setTimeout(resolve, 500, pending))]);
        assert.notEqual(error, pending, `pending after ${allowed} reads`);
        assert.match(error.code ?? 'untyped', /^ERR_TAILCAT_/);
        assert.ok(sockets.slice(before).every(ws => ws.closed), `open socket after ${allowed} reads`);
        completed = reads <= allowed;
    }
    assert.ok(sockets.length > 0);
});

test('discovery snapshots getters once and checks cancellation after reading url', async t => {
    const {fetchDerpMap, AbortError} = await entry();
    const controller = new AbortController();
    let reads = 0;
    const fetch = t.mock.method(globalThis, 'fetch', async () => { throw Error('unexpected contact'); });
    await assert.rejects(fetchDerpMap({
        get signal() { reads++; return controller.signal; },
        get url() { controller.abort(); return 'https://localhost/'; },
    }), e => e instanceof AbortError && e.code === 'ABORT_ERR');
    assert.equal(reads, 1);
    assert.equal(fetch.mock.callCount(), 0);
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

test('drain before listen honours an aborted signal', async t => {
    const {init, Server, AbortError, InvalidInputError, StreamError} = await entry();
    await init(await bytes());
    const socket = t.mock.method(globalThis, 'WebSocket', function () { throw Error('contact'); });
    const server = await Server.start(options);
    t.after(() => server.close());
    await server.drain(100);
    await server.drain(100, {signal:new AbortController().signal});
    const signal = AbortSignal.abort();
    await assert.rejects(server.drain(0, {signal}), InvalidInputError);
    await assert.rejects(server.drain(100, {signal}), e => e instanceof AbortError && e.code === 'ABORT_ERR');
    await server.close();
    await assert.rejects(server.drain(100, {signal}), e => e instanceof StreamError && e.code === 'ERR_TAILCAT_CLOSED');
    assert.equal(socket.mock.callCount(), 0);
});

test('an invalid invitation or pin is reported whatever the identity state', async t => {
    const {init, Identity, Server, Client, InvalidInputError, StreamError, AbortError} = await entry();
    await init(await bytes());
    const socket = t.mock.method(globalThis, 'WebSocket', function () { throw Error('contact'); });
    const issuer = await Server.start(options);
    const identity = Identity.generate();
    t.after(async () => { await issuer.close(); await identity.close(); });
    const offer = issuer.address();
    const connect = (text, extra) => Client.connect(text, {...options, identity, ...extra});
    const code = (type, value) => e => e instanceof type && e.code === value;
    const refusesInput = async state => {
        for (const text of ['bad', 'tc', 'tcAAAA', offer + '=', undefined]) {
            await assert.rejects(connect(text), code(InvalidInputError, 'ERR_TAILCAT_INVALID_ADDRESS'), state);
        }
        await assert.rejects(connect(offer, {expected:new Uint8Array(32).fill(1)}),
            code(InvalidInputError, 'ERR_TAILCAT_INVALID_KEY'), state);
    };
    await refusesInput('free');
    // Neither a refusal nor an abort may leave the identity taken.
    await assert.rejects(connect(offer, {signal:AbortSignal.abort()}), AbortError);
    const server = await Server.start({...options, identity});
    await refusesInput('held');
    await assert.rejects(connect(offer), code(StreamError, 'ERR_TAILCAT_CAPACITY'));
    // A busy refusal must leave the owner untouched.
    assert.ok(server.address().startsWith('tc'));
    await assert.rejects(Server.start({...options, identity}), code(StreamError, 'ERR_TAILCAT_CAPACITY'));
    await server.close();
    await refusesInput('server closed');
    await identity.close();
    await refusesInput('identity closed');
    await assert.rejects(connect(offer), code(StreamError, 'ERR_TAILCAT_CLOSED'));
    assert.equal(socket.mock.callCount(), 0);
});

// A compiler that happens to keep a removable write looks the same at run time,
// so the guarantee itself can only be checked in the source.
test('freed heap blocks are erased with writes the compiler may not remove', async () => {
    const source = await readFile(new URL('./src/lib.rs', import.meta.url), 'utf8');
    const dealloc = source.match(/unsafe fn dealloc\([\s\S]*?\n    }\n/)?.[0] ?? '';
    assert.match(dealloc, /for \w+ in 0\.\.layout\.size\(\)[\s\S]*write_volatile\([\s\S]*compiler_fence\(Ordering::SeqCst\)[\s\S]*System\.dealloc\(/);
    assert.doesNotMatch(dealloc, /black_box|write_bytes/);
});

test('the optimized allocator clears a freed block', async () => {
    const {default: load} = await import('./target/bundle/tailcat.js');
    const wasm = await load({module_or_path:await bytes()});
    for (const size of [64, 109, 4096, 65536]) {
        const block = wasm.__wbindgen_malloc(size, 1);
        new Uint8Array(wasm.memory.buffer, block, size).fill(0xa5);
        wasm.__wbindgen_free(block, size, 1);
        // The system allocator reuses the first words for its free list.
        const left = new Uint8Array(wasm.memory.buffer, block, size).subarray(16, size - 8);
        assert.ok(!left.includes(0xa5), `${size} bytes`);
    }
});

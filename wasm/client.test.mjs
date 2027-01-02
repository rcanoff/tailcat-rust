// Run with node --test wasm/client.test.mjs after sh wasm/build.sh.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';
import init, {Identity} from './target/bundle/tailcat.js';
import {invitation, pair} from './target/bundle/pairing.js';
import {init as load, Identity as BrowserIdentity, Server, fetchDerpMap, fastestRegion,
    AdmissionError, RelayError, TimeoutError} from './target/bundle/index.mjs';

test('expiry during validation prevents contact', async t => {
    let now = 0;
    t.mock.method(performance, 'now', () => now);
    const socket = t.mock.method(globalThis, 'WebSocket', function () { throw Error('contact'); });
    const candidates = [JSON.stringify(region)];
    Object.defineProperty(candidates, 0, {get() { now = 10; return JSON.stringify(region); }});
    await assert.rejects(fastestRegion(candidates, {timeoutMs:10}), e => e instanceof TimeoutError && e.code === 'ERR_TAILCAT_TIMED_OUT');
    assert.equal(socket.mock.callCount(), 0);
});

const node = {HostName:'localhost'};
const region = {RegionID:1, Nodes:[node]};
test('late server key cannot beat a delayed timer', async t => {
    let now = 0;
    t.mock.method(performance, 'now', () => now);
    const original = globalThis.WebSocket;
    t.after(() => { globalThis.WebSocket = original; });
    globalThis.WebSocket = function () {
        this.protocol = 'derp';
        this.close = () => {};
        queueMicrotask(() => {
            now = 3001;
            const data = new Uint8Array(45);
            data.set([1,0,0,0,40,68,69,82,80,240,159,148,145,9]);
            this.onmessage({data:data.buffer});
        });
    };
    await assert.rejects(fastestRegion([JSON.stringify(region)]),
        e => e instanceof RelayError && e.code === 'ERR_TAILCAT_RELAY_UNAVAILABLE');
});

for (const [kind, value] of [['surrogate','\ud800'], ['long','a'.repeat(257)]]) {
    for (const field of ['RegionCode','RegionName','Name']) {
        test(`${kind} ${field}`, async t => {
            const Nodes = field === 'Name' ? [{Name:value,...node}] : [node];
            const entry = field === 'Name' ? {RegionID:1, Nodes} : {RegionID:1, [field]:value, Nodes};
            t.mock.method(globalThis, 'fetch', async () => Response.json({Regions:{1:entry}}));
            await assert.rejects(fetchDerpMap(), e => e instanceof RelayError && e.code === 'ERR_TAILCAT_MAP_UNAVAILABLE');
        });
    }
}

for (const [name, Regions, code] of [
    ['uppercase pin', {1:{...region, Nodes:[{...node, CertName:'SHA256-RAW:' + 'A'.repeat(64)}]}}, 'invalid-map'],
    ['node limit', {1:{...region, Nodes:Array(65).fill(node)}}, 'invalid-map'],
    ['region limit', Object.fromEntries(Array.from({length:257}, (_,i) => [i+1, {...region, RegionID:i+1}])), 'invalid-map'],
    ['large map deadline', {1:{...region, Nodes:Array(30000).fill(node)}}, 'deadline'],
]) {
    test(name, async t => {
        const response = Response.json({Regions});
        t.mock.method(globalThis, 'fetch', async () => response);
        const expected = e => code === 'deadline' ? e instanceof TimeoutError && e.code === 'ERR_TAILCAT_TIMED_OUT' :
            e instanceof RelayError && e.code === 'ERR_TAILCAT_MAP_UNAVAILABLE';
        await assert.rejects(fetchDerpMap({timeoutMs:code === 'deadline' ? 1 : 3000}), expected);
        if (code === 'invalid-map') {
            await assert.rejects(fastestRegion(Object.values(Regions).map(r => JSON.stringify(r))), expected);
        }
    });
}

test('allow snapshots a reusable Buffer', async () => {
    await load(await readFile(new URL('./target/bundle/tailcat_bg.wasm', import.meta.url)));
    const relay = 'wss://localhost/derp';
    const server = await Server.start({relay, approved:relay, native, timeoutMs:5000});
    try {
        const key = Buffer.alloc(32, 1);
        await server.allow(key);
        key.fill(2);
        await assert.rejects(server.allow(key), e => e instanceof AdmissionError && e.code === 'ERR_TAILCAT_CAPACITY');
        await server.allow(Buffer.alloc(32, 1));
    } finally { await server.close(); }
});

const relay = 'wss://localhost/derp';
const native = {h:'localhost', t:'', 4:'', 6:'', s:0, d:0};
const offerOf = bytes => 'tc' + Buffer.from(bytes).toString('base64url');
const key = n => Buffer.alloc(32, n);
const expected = key(1);
// Fixed synthetic CBOR fixtures: old six-field node and native host-only node.
const prefix = 'a461705820' + '01'.repeat(32) + '616b5820' + '02'.repeat(32)
    + '61715820' + '03'.repeat(32) + '617281a1614e81';
const hostname = '6168696c6f63616c686f7374';
const compact = prefix + 'a1' + hostname;
const explicit = prefix + 'a6' + hostname + '617460613460613660617300616400';
const hexOffer = hex => offerOf(Buffer.from(hex, 'hex'));
const open = (offer, node = native) => pair({start:material => material.slice()},
    {offer, expected, native:node}, relay, relay).session;

async function linearMemory() {
    const module_or_path = await readFile(new URL('./target/bundle/tailcat_bg.wasm', import.meta.url));
    return (await init({module_or_path})).memory;
}

// Every single-bit change to every byte of a compact invitation, then every value
// of the q field's head, name, type and length bytes. Which refusal (or success)
// a change causes must not matter.
test('compact mutations leave no raw or encoded PSK at either entry', async t => {
    const {Client, validateInvitation} = await import('./target/bundle/index.mjs');
    const memory = await linearMemory();
    await load(await readFile(new URL('./target/bundle/tailcat_bg.wasm', import.meta.url)));
    t.mock.method(globalThis, 'WebSocket', function () { throw Error('offline'); });
    const valid = Buffer.from(compact, 'hex');
    valid.set(crypto.getRandomValues(new Uint8Array(32)), 77);
    assert.equal(valid.subarray(73,77).toString('hex'), '61715820');
    const mutations = [];
    for (let at = 0; at < valid.length; at++) {
        for (let bit = 0; bit < 8; bit++) mutations.push([at, valid[at] ^ 1 << bit]);
    }
    for (let at = 73; at < 77; at++) {
        for (let value = 0; value < 256; value++) if (value !== valid[at]) mutations.push([at, value]);
    }
    const held = (raw, text) => {
        const heap = Buffer.from(memory.buffer);
        return [77,85,93].some(at => heap.includes(raw.subarray(at, at + 16)))
            || [106,126].some(at => heap.includes(text.slice(at, at + 20)));
    };
    // A live session holds the PSK, so a blind search fails here.
    const identity = Identity.generate();
    const {session} = pair(identity, {offer:offerOf(valid), expected, native}, relay, relay);
    assert.ok(held(valid, offerOf(valid)), 'PSK search is blind');
    session.free();
    identity.free();
    const calls = {
        validateInvitation,
        'Client.connect': text => Client.connect(text, {native, relay, approved:relay}),
    };
    const leaks = [], outcomes = {};
    for (const [at, value] of [[0, valid[0]], ...mutations]) {
        const raw = Buffer.from(valid);
        raw[at] = value;
        const text = offerOf(raw);
        for (const [name, call] of Object.entries(calls)) {
            let outcome = 'accepted';
            try { await call(text); } catch (error) { outcome = error.code; }
            assert.match(outcome, /^(accepted|ERR_TAILCAT_[A-Z_]+)$/);
            const key = `${name} ${outcome}`;
            outcomes[key] = (outcomes[key] ?? 0) + 1;
            if (held(raw, text)) leaks.push(`${name} byte ${at} = ${value}: ${outcome}`);
        }
    }
    t.diagnostic(`${mutations.length} mutations, ${leaks.length} leaks, ${JSON.stringify(outcomes)}`);
    assert.deepEqual(leaks.slice(0, 20), [], `${leaks.length} leaks`);
});

function forgotten(memory, address) {
    const heap = Buffer.from(memory.buffer);
    const raw = Buffer.from(address.slice(2), 'base64url');
    assert.equal(raw[74], 113);
    assert.equal(heap.includes(address), false);
    assert.equal(heap.includes(raw.subarray(77,109)), false, 'raw PSK');
    assert.equal(heap.includes(address.slice(14,174)), false, 'encoded invitation span');
    assert.equal(heap.includes(address.slice(106,146)), false, 'encoded PSK');
}

for (const supplied of [false, true]) {
    test(`server close forgets invitation with ${supplied ? 'supplied' : 'generated'} identity`, async () => {
        await load(await readFile(new URL('./target/bundle/tailcat_bg.wasm', import.meta.url)));
        const memory = await linearMemory();
        const identity = supplied ? BrowserIdentity.generate() : undefined;
        const server = await Server.start({identity, region:JSON.stringify(region)});
        const address = server.address();
        await server.close();
        try { forgotten(memory, address); } finally { await identity?.close(); }
    });
}

for (const refused of [true, false]) {
    test(`Wasm forgets PSK after ${refused ? 'pin refusal' : 'session close'}`, async () => {
        const memory = await linearMemory();
        const secret = crypto.getRandomValues(new Uint8Array(32));
        const bytes = Buffer.from(compact, 'hex');
        bytes.set(secret, 77);
        const offer = offerOf(bytes);
        const identity = Identity.generate();
        const connect = () => pair(identity, {offer, expected:refused ? key(4) : expected,
            native}, relay, relay);
        const check = () => forgotten(memory, offer);
        try {
            check();
            if (refused) assert.throws(connect, e => e === 'peer');
            else connect().session.free();
            check();
        } finally { identity.free(); }
    });
}

test('a closed identity refuses a valid invitation without keeping its PSK', async t => {
    const {Client} = await import('./target/bundle/index.mjs');
    await load(await readFile(new URL('./target/bundle/tailcat_bg.wasm', import.meta.url)));
    const memory = await linearMemory();
    const socket = t.mock.method(globalThis, 'WebSocket', function () { throw Error('contact'); });
    const bytes = Buffer.from(compact, 'hex');
    bytes.set(crypto.getRandomValues(new Uint8Array(32)), 77);
    const offer = offerOf(bytes);
    const identity = BrowserIdentity.generate();
    await identity.close();
    await assert.rejects(Client.connect(offer, {identity, native, relay, approved:relay}),
        e => e.code === 'ERR_TAILCAT_CLOSED');
    forgotten(memory, offer);
    assert.equal(socket.mock.callCount(), 0);
});

test('listener close wipes PSK in JS and Wasm', async () => {
    const memory = await linearMemory();
    const material = crypto.getRandomValues(new Uint8Array(64));
    const secret = material.slice(32);
    const identity = Identity.generate();
    try {
        const address = invitation(identity, secret, native);
        identity.listen(material, 80).free();
        assert.ok(material.every(byte => byte === 0));
        forgotten(memory, address);
    } finally { identity.free(); }
});

test('private invitation corpus', async () => {
    await linearMemory();
    for (const hex of [compact, explicit, compact.replace(/^a4/, 'a56179f4')]) {
        assert.ok(Buffer.concat([expected, key(3)]).equals(open(hexOffer(hex))));
    }
    const invalid = [
        hexOffer(compact) + '=', 'tc++//', 'tc' + 'A'.repeat(87383),
        ...[
            compact + '00', compact.slice(0,-2), compact.replace(/^a4/, 'bf') + 'ff',
            compact.replace(/^a4/, 'b804'), compact.replace('5820','590020'),
            compact.replace('7281','729f') + 'ff', compact.replace('7281','7280'),
            compact.replace('7281','7282') + 'a0', compact.replace('4e81','4e82') + 'a0',
            compact.replace('4e81','4e80'), compact.replace(/^a4/, 'a5616900'),
            compact.replace(/^a4/, 'a56179f4') + '6179f4',
            compact.replace('a1'+hostname, 'a2'+hostname+hostname),
            compact.replace('a1'+hostname, 'a2'+hostname+'6178f4'),
            compact.replace('02'.repeat(32),'01'.repeat(32)),
            ...[1,2,3].map(n => compact.replace(key(n).toString('hex'),'00'.repeat(32))),
        ].map(hexOffer),
    ];
    for (const value of invalid) assert.throws(() => open(value), e => e === 'offer');
    assert.throws(() => open(hexOffer(compact.replace(/^a4/, 'a56179f5'))), e => e === 'hybrid');
    assert.throws(() => open(hexOffer(compact.replace('01'.repeat(32),'04'.repeat(32)))), e => e === 'peer');
    assert.throws(() => open(hexOffer(compact), {...native,h:'other'}), e => e === 'unapproved');
    assert.throws(() => open(hexOffer(explicit), {...native,d:443}), e => e === 'unapproved');
});

test('browser emits native compact invitations and enforces host boundaries', async () => {
    await linearMemory();
    const id = Identity.generate();
    try {
        const emit = h => invitation(id, key(3), {...native,h});
        const max = ['a'.repeat(63),'b'.repeat(63),'c'.repeat(63),'d'.repeat(61)].join('.');
        for (const h of [max+'d', 'a'.repeat(65400), 'a'.repeat(64), '-bad', 'bad.']) {
            assert.throws(() => emit(h), e => e === 'policy');
        }
        for (const h of [max, native.h]) {
            const offer = emit(h);
            const {session:material} = pair({start:b => b.slice()}, {offer, expected:id.public(),
                native:{...native,h}}, relay, relay);
            assert.ok(Buffer.concat([id.public(),key(3)]).equals(material));
            if (h === native.h) assert.equal(Buffer.from(offer.slice(2),'base64url').length, compact.length/2);
        }
    } finally { id.free(); }
});

test('64 KiB limit counts compact bytes, not omitted defaults', async () => {
    await linearMemory();
    const id = Identity.generate();
    try {
        // Two bytes for the t field name and three for the long text header.
        const t = 'a'.repeat(65536 - compact.length/2 - 5);
        const offer = invitation(id, key(3), {...native,t});
        assert.equal(Buffer.from(offer.slice(2),'base64url').length, 65536);
        const {session:material} = pair({start:b => b.slice()}, {offer, expected:id.public(),
            native:{...native,t}}, relay, relay);
        assert.ok(Buffer.concat([id.public(),key(3)]).equals(material));
        assert.throws(() => invitation(id, key(3), {...native,t:t+'a'}), e => e === 'policy');
    } finally { id.free(); }
});

// Run with node --test wasm/client.test.mjs after sh wasm/build.sh.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';
import init from './target/bundle/browser_check.js';
import {Server, fetchDerpMap, fastestRegion, RelayError} from './target/bundle/client.js';

test('expiry during validation prevents contact', async t => {
    let now = 0;
    t.mock.method(performance, 'now', () => now);
    const socket = t.mock.method(globalThis, 'WebSocket', function () { throw Error('contact'); });
    const candidates = [JSON.stringify(region)];
    Object.defineProperty(candidates, 0, {get() { now = 10; return JSON.stringify(region); }});
    await assert.rejects(fastestRegion(candidates, {timeoutMs:10}), e => e instanceof RelayError && e.code === 'deadline');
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
    await assert.rejects(fastestRegion([JSON.stringify(region)]), {code:'unavailable'});
});

for (const [kind, value] of [['surrogate','\ud800'], ['long','a'.repeat(257)]]) {
    for (const field of ['RegionCode','RegionName','Name']) {
        test(`${kind} ${field}`, async t => {
            const Nodes = field === 'Name' ? [{Name:value,...node}] : [node];
            const entry = field === 'Name' ? {RegionID:1, Nodes} : {RegionID:1, [field]:value, Nodes};
            t.mock.method(globalThis, 'fetch', async () => Response.json({Regions:{1:entry}}));
            await assert.rejects(fetchDerpMap(), {code:'invalid-map'});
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
        const expected = e => e instanceof RelayError && e.code === code;
        await assert.rejects(fetchDerpMap({timeoutMs:code === 'deadline' ? 1 : 3000}), expected);
        if (code === 'invalid-map') {
            await assert.rejects(fastestRegion(Object.values(Regions).map(r => JSON.stringify(r))), expected);
        }
    });
}

test('allow snapshots a reusable Buffer', async () => {
    const module_or_path = await readFile(new URL('./target/bundle/browser_check_bg.wasm', import.meta.url));
    await init({module_or_path});
    const relay = 'wss://localhost/derp';
    const server = await Server.start({relay, approved:relay, timeoutMs:5000});
    try {
        const key = Buffer.alloc(32, 1);
        await server.allow(key);
        key.fill(2);
        await assert.rejects(server.allow(key), error => error === 'capacity');
        await server.allow(Buffer.alloc(32, 1));
    } finally { await server.close(); }
});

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
for (const [name, Regions, code] of [
    ['uppercase pin', {1:{...region, Nodes:[{...node, CertName:'SHA256-RAW:' + 'A'.repeat(64)}]}}, 'invalid-map'],
    ['node limit', {1:{...region, Nodes:Array(65).fill(node)}}, 'invalid-map'],
    ['region limit', Object.fromEntries(Array.from({length:257}, (_,i) => [i+1, {...region, RegionID:i+1}])), 'invalid-map'],
    ['large map deadline', {1:{...region, Nodes:Array(50000).fill(node)}}, 'deadline'],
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

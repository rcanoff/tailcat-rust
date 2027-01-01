// Run with node --test wasm/client.test.mjs after sh wasm/build.sh.
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';
import init from './target/bundle/browser_check.js';
import {Server} from './target/bundle/client.js';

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

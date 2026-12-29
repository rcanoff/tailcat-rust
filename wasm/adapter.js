import { createIdentity } from './assets/local/client.js';
import init from './assets/local/browser_check.js';
import preflight, { Probe } from './probe.js';

const step = async data => {
    const response = await fetch('/step', {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify(data), cache: 'no-store', signal: AbortSignal.timeout(12000),
    });
    if (!response.ok) throw Error('fixture');
    if (response.status !== 204) return response.json();
};

await preflight();
const probe = Probe.begin();
await new Promise(resolve => setTimeout(resolve, 100));
if (!probe.finish()) throw Error('preflight');
let identity = await createIdentity();
const wasm = await init();
let pairing = await step({key:[...identity.publicKey]});
const {mode, wrong} = pairing;
const trusted = `wss://${location.host}/derp`;

// Mutate the native compact p,k,q,r fixture, never the trusted service.
function rejectedPairings() {
    const encoding = {alphabet:'base64url', omitPadding:true};
    const bytes = Uint8Array.fromBase64(pairing.offer.slice(2), encoding);
    const changed = edit => {
        const copy = [...bytes];
        edit(copy);
        return {offer:'tc' + Uint8Array.from(copy).toBase64(encoding)};
    };
    const variants = [
        {offer:'invalid'}, {offer:pairing.offer + '='}, {offer:'tc' + 'A'.repeat(87383)},
        changed(b => b.push(0)), changed(b => b.pop()),
        changed(b => { b[0]++; b.push(0x61, 121, 0xf5); }), // hybrid
        changed(b => { b[0]--; b.splice(73, 36); }), // absent q
        changed(b => b.fill(0, 77, 109)),
        changed(b => { b[76]--; b.splice(77, 1); }),
        changed(b => { b[74] = 112; }), // duplicate p
        changed(b => b.copyWithin(41, 5, 37)), // discovery equals server
        {expected:pairing.expected.map(b => b ^ 1)},
        {native:{...pairing.native, d:pairing.native.d ^ 1}},
        {port:0}, {port:65536}, {port:1.5},
    ];
    for (const variant of variants) {
        try { identity.open({...pairing, ...variant, relay:wrong, approved:wrong, timeoutMs:3500}).close(); }
        catch (error) { if (error === 'policy') continue; throw error; }
        throw Error('accepted invalid pairing');
    }
    return variants.length;
}
const tests = mode === 'denied' ? [mode,'control'] : mode === 'fresh' ? [mode,mode] : [mode];
for (const test of tests) {
    if (!identity) {
        identity = await createIdentity();
        const fresh = await step({key:[...identity.publicKey]});
        if (fresh.offer === pairing.offer) throw Error('reused invitation');
        pairing = fresh;
    }
    let observation;
    const relay = wrong || trusted;
    let session;
    const controller = new AbortController();
    const timeout = test === 'cancel' && setTimeout(() => controller.abort(), 300);
    try {
        session = identity.open({...pairing, relay, approved:test === 'untrusted' ? wrong : trusted,
            signal:controller.signal, timeoutMs:3500, budget:test === 'queue' ? 32 : 65536});
        const binary = test === 'binary';
        const request = binary ? Uint8Array.from({length:65537}, (_, i) => (i * 37 + (i >> 8)) & 255)
            : new TextEncoder().encode('ping\n');
        const reply = binary ? request.map(byte => byte ^ 255) : new TextEncoder().encode('pong\n');
        const buffer = new Uint8Array(4096);
        let sent = 0, received = 0, reads = 0, partial = false, rejected = false;
        let result;
        try {
            while (sent < request.length) {
                const chunk = request.subarray(sent, sent + 32769);
                const n = await session.write(chunk);
                partial ||= n < chunk.length;
                sent += n;
            }
            await session.finishWriting();
            if (binary) {
                try { await session.write(request.subarray(0, 1)); }
                catch (error) { if (error !== 'finished') throw error; rejected = true; }
            }
            for (;;) {
                const n = await session.read(buffer);
                if (!n) {
                    result = received === reply.length ? 'complete' : 'incomplete';
                    break;
                }
                for (let i = 0; i < n; i++) {
                    if (buffer[i] !== reply[received + i]) throw 'unexpected';
                }
                received += n;
                reads++;
                if (test === 'cancel-read' && received === 5) controller.abort();
                if (test === 'interrupt' && received === 2) await step({stage:'cut',received});
            }
        } catch (error) { result = error; }
        if (await session.close() === 'close-timeout') result = 'close-timeout';
        observation = {mode:test, result, stage:session.stage, received, reads,
            partial, rejected, memory:wasm.memory.buffer.byteLength};
    } catch (error) {
        if (error !== 'policy' || test !== 'unapproved') throw error;
        observation = {mode:test, result:error, rejectedPairings:rejectedPairings(),
            memory:wasm.memory.buffer.byteLength};
    } finally { clearTimeout(timeout); await session?.close(); }
    await step(observation);
    if (test !== 'denied') {
        await identity.close();
        identity = null;
        await step({stage:'disposed'});
    }
}

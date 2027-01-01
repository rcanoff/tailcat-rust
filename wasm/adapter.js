import { init, Client, Identity } from './assets/local/index.mjs';
import load from './assets/local/tailcat.js';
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
await init();
// The module is already loaded, so this only exposes its memory.
const {memory} = await load();
let identity = Identity.generate();
let pairing = await step({key:[...identity.publicKey]});
const {mode, wrong} = pairing;
const trusted = `wss://${location.host}/derp`;
const wait = {timeoutMs:3500};
const encoding = {alphabet:'base64url', omitPadding:true};
const decode = offer => Uint8Array.fromBase64(offer.slice(2), encoding);

function code(error) {
    if (typeof error?.code !== 'string') throw error;
    return error.code;
}
async function rejects(run, want) {
    let got;
    try { await run(); } catch (error) { got = code(error); }
    if (got !== want) throw Error(`expected ${want}, got ${got}`);
}
function connect(options) {
    const {offer, native, expected, ...rest} = {...pairing, ...options};
    return Client.connect(offer, {identity, native, ...wait, ...rest,
        ...(expected && {expected:Uint8Array.from(expected)})});
}

// Mutate the native compact p,k,q,r fixture, never the trusted service.
async function rejectedPairings() {
    const bytes = decode(pairing.offer);
    const changed = edit => {
        const copy = [...bytes];
        edit(copy);
        return {offer:'tc' + Uint8Array.from(copy).toBase64(encoding)};
    };
    const variants = {
        ERR_TAILCAT_INVALID_ADDRESS: [
            {offer:'invalid'}, {offer:pairing.offer + '='}, {offer:'tc' + 'A'.repeat(87383)},
            changed(b => b.push(0)), changed(b => b.pop()),
            changed(b => b.fill(0, 77, 109)),
            changed(b => { b[76]--; b.splice(77, 1); }),
            changed(b => { b[74] = 112; }), // duplicate p
            changed(b => b.copyWithin(41, 5, 37)), // discovery equals server
        ],
        ERR_TAILCAT_UNSUPPORTED_HYBRID: [changed(b => { b[0]++; b.push(0x61, 121, 0xf5); })],
        ERR_TAILCAT_PSK_REQUIRED: [changed(b => { b[0]--; b.splice(73, 36); })],
        ERR_TAILCAT_INVALID_KEY: [{expected:pairing.expected.map(b => b ^ 1)}],
        ERR_TAILCAT_UNAPPROVED_RELAY: [{native:{...pairing.native, d:pairing.native.d ^ 1}}],
    };
    let count = 0;
    for (const [want, list] of Object.entries(variants)) {
        for (const variant of list) {
            await rejects(() => connect({...variant, relay:wrong, approved:wrong}), want);
            count++;
        }
    }
    return count;
}
async function rejectedPorts(client) {
    const ports = [0, 65536, 1.5];
    for (const port of ports) await rejects(() => client.dial(port, wait), 'ERR_TAILCAT_INVALID_PORT');
    return ports.length;
}

// Searches linear memory for the invitation's PSK, decoded and as sent.
function exposed() {
    const bytes = decode(pairing.offer);
    if (bytes[74] !== 113) throw Error('unexpected invitation layout');
    const heap = new Uint8Array(memory.buffer);
    const text = new TextEncoder().encode(pairing.offer.slice(2 + 104, 2 + 144)); // bytes 78 to 108
    const found = secret => {
        for (let at = -1; (at = heap.indexOf(secret[0], at + 1)) >= 0;) {
            if (secret.every((b, i) => heap[at + i] === b)) return true;
        }
        return false;
    };
    return {raw:found(bytes.subarray(77, 109)), text:found(text)};
}

async function exchange(stream, test, seen) {
    const binary = test === 'binary';
    const request = binary ? Uint8Array.from({length:8193}, (_, i) => (i * 37 + (i >> 8)) & 255)
        : new TextEncoder().encode('ping\n');
    const reply = binary ? request.map(byte => byte ^ 255) : new TextEncoder().encode('pong\n');
    const buffer = new Uint8Array(4096);
    for (let sent = 0; sent < request.length;) {
        const chunk = request.subarray(sent, sent + 4097);
        const n = await stream.write(chunk, wait);
        seen.partial ||= n < chunk.length;
        sent += n;
    }
    await stream.finishWriting(wait);
    if (binary) {
        await rejects(() => stream.write(request.subarray(0, 1), wait), 'ERR_TAILCAT_CLOSED');
        seen.rejected = true;
    }
    for (;;) {
        const options = {...wait};
        if (seen.received === reply.length) {
            if (test === 'missing-eof' || test === 'read-timeout') options.timeoutMs = 500;
            if (test === 'cancel-read') options.signal = AbortSignal.timeout(100);
        }
        const n = await stream.read(buffer, options);
        if (!n) return seen.received === reply.length ? 'complete' : 'incomplete';
        for (let i = 0; i < n; i++) {
            if (buffer[i] !== reply[seen.received + i]) throw Error('unexpected reply');
        }
        seen.received += n;
        seen.reads++;
        if (test === 'interrupt' && seen.received === 2) await step({stage:'cut', received:2});
    }
}

const tests = mode === 'denied' ? [mode,'control'] : mode === 'fresh' ? [mode,mode] : [mode];
for (const test of tests) {
    if (!identity) {
        identity = Identity.generate();
        const fresh = await step({key:[...identity.publicKey]});
        if (fresh.offer === pairing.offer) throw Error('reused invitation');
        pairing = fresh;
    }
    const seen = {mode:test, stage:'connect', received:0, reads:0, partial:false, rejected:false};
    const options = {relay:wrong || trusted, approved:test === 'untrusted' ? wrong : trusted,
        budget:test === 'queue' ? 32 : 65536};
    if (test === 'cancel') options.signal = AbortSignal.timeout(300);
    if (test === 'expected-omitted') options.expected = undefined;
    if (test === 'expected-enforced') options.expected = pairing.expected.map(b => b ^ 1);
    const memoryCase = test === 'idle-close' || test === 'dial-invalid';
    const idleAbort = test === 'dial-invalid' ? new AbortController() : undefined;
    if (idleAbort) options.signal = idleAbort.signal;
    let client, stream;
    try {
        client = await connect(options);
        seen.stage = 'dial';
        if (test === 'control' || test === 'dial-invalid') seen.rejectedPorts = await rejectedPorts(client);
        if (memoryCase) {
            // A live session holds the PSK, which proves the search can find it.
            if (!exposed().raw) throw Error('PSK search found nothing in a live session');
            if (idleAbort) {
                idleAbort.abort();
                if (exposed().raw) throw Error('idle abort retained PSK');
                await rejects(() => client.dial(pairing.port, wait), 'ABORT_ERR');
            }
            seen.result = 'complete';
        } else {
            stream = await client.dial(pairing.port, wait);
            if (!stream.peerKey.every((b,i) => b === pairing.expected[i])) throw Error('wrong peer');
            await rejects(() => client.dial(pairing.port, wait), 'ERR_TAILCAT_CAPACITY');
            seen.stage = 'stream';
            seen.result = await exchange(stream, test, seen);
        }
    } catch (error) { seen.result = code(error); }
    if (stream) {
        // A failure ends the stream, so every later call reports it again.
        if (test === 'read-timeout') {
            await rejects(() => stream.read(new Uint8Array(1), wait), seen.result);
            await rejects(() => stream.write(new Uint8Array(1), wait), seen.result);
        }
        if (seen.result.includes('ERR_') || seen.result === 'ABORT_ERR') await rejects(() => stream.close(wait), seen.result);
        else await stream.close(wait);
    }
    await client?.close();
    if (memoryCase || stream) {
        const {raw, text} = exposed();
        if (raw || text) seen.result = 'psk-exposed';
    }
    if (test === 'unapproved') seen.rejectedPairings = await rejectedPairings();
    await step({...seen, memory:memory.buffer.byteLength});
    if (test !== 'denied') {
        await identity.close();
        identity = null;
        await step({stage:'disposed'});
    }
}

import * as sdk from './assets/local/index.mjs';
import load, { Session } from './assets/local/tailcat.js';
import preflight, { Probe } from './probe.js';

const {init, Client, Identity} = sdk;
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

// Observe the protocol stage each session ends in, and every socket and timer
// the client creates. A failed connect returns no client to ask.
let ended, timed = false;
const free = Session.prototype.free;
Session.prototype.free = function() {
    ended = this.stage();
    free.call(this);
};
const sockets = [], timers = new Set();
globalThis.WebSocket = class extends WebSocket {
    constructor(...args) {
        super(...args);
        sockets.push(this);
    }
};
const {setTimeout:later, setInterval:repeat, clearTimeout:clear} = globalThis;
const track = id => {
    timed = true;
    timers.add(id);
    return id;
};
globalThis.setTimeout = (run, ms) => {
    const id = later(() => { timers.delete(id); run(); }, ms);
    return track(id);
};
globalThis.setInterval = (run, ms) => track(repeat(run, ms));
globalThis.clearTimeout = globalThis.clearInterval = id => { timers.delete(id); clear(id); };
const pause = ms => new Promise(resolve => later(resolve, ms));

// Stops before the client's 500 ms close grace, so a close that only the grace
// timer would end still counts as live.
async function leftovers() {
    const live = () => sockets.filter(ws => ws.readyState !== WebSocket.CLOSED).length;
    for (const end = performance.now() + 400; live() && performance.now() < end;) await pause(10);
    await pause(0);
    if (sockets.length && !timed) throw Error('timer observation missed the client');
    const seen = {opened:sockets.length, live:[live(), timers.size]};
    sockets.length = 0;
    timed = false;
    return seen;
}

let identity = Identity.generate();
let pairing = await step({key:[...identity.publicKey]});
const {mode, wrong} = pairing;
const trusted = `wss://${location.host}/derp`;
const wait = {timeoutMs:3500};
const encoding = {alphabet:'base64url', omitPadding:true};
const decode = offer => Uint8Array.fromBase64(offer.slice(2), encoding);

// Names the exact exported class and code. Anything else is a fixture failure.
function outcome(error) {
    const type = sdk[error?.name];
    if (!type || error.constructor !== type || typeof error.code !== 'string') throw error;
    return `${error.name} ${error.code}`;
}
async function rejects(run, want) {
    let got;
    try { await run(); } catch (error) { got = outcome(error); }
    if (got !== want) throw Error(`expected ${want}, got ${got}`);
}
function connect({lateAbort, ...options}) {
    const {offer, native, expected, ...rest} = {...pairing, ...options};
    const settings = {identity, native, ...wait, ...rest,
        ...(expected && {expected:Uint8Array.from(expected)})};
    // Aborts while connect reads its options, after the signal was still live on entry.
    if (lateAbort) {
        settings.expected.some = () => { throw Error('caller key method invoked'); };
        Object.defineProperty(settings, 'region', {enumerable:true, get() { lateAbort.abort(); }});
    }
    return Client.connect(offer, settings);
}

// Mutate the native compact p,k,q,r fixture, never the trusted service.
async function rejectedPairings(seen) {
    const bytes = decode(pairing.offer);
    const changed = edit => {
        const copy = [...bytes];
        edit(copy);
        return {offer:'tc' + Uint8Array.from(copy).toBase64(encoding)};
    };
    const variants = {
        'InvalidInputError ERR_TAILCAT_INVALID_ADDRESS': [
            {offer:'invalid'}, {offer:pairing.offer + '='}, {offer:'tc' + 'A'.repeat(87383)},
            changed(b => b.push(0)), changed(b => b.pop()),
            changed(b => b.fill(0, 77, 109)),
            changed(b => { b[76]--; b.splice(77, 1); }),
            changed(b => { b[74] = 112; }), // duplicate p
            changed(b => b.copyWithin(41, 5, 37)), // discovery equals server
        ],
        'InvalidInputError ERR_TAILCAT_UNSUPPORTED_HYBRID': [changed(b => { b[0]++; b.push(0x61, 121, 0xf5); })],
        'InvalidInputError ERR_TAILCAT_PSK_REQUIRED': [changed(b => { b[0]--; b.splice(73, 36); })],
        'InvalidInputError ERR_TAILCAT_INVALID_KEY': [{expected:pairing.expected.map(b => b ^ 1)}],
        'RelayError ERR_TAILCAT_UNAPPROVED_RELAY': [{native:{...pairing.native, d:pairing.native.d ^ 1}}],
    };
    let count = 0;
    const exposures = [];
    for (const [want, list] of Object.entries(variants)) {
        for (const variant of list) {
            await rejects(() => connect({...variant, relay:wrong, approved:wrong}), want);
            const {raw, text} = exposed(variant.offer);
            if (raw || text) exposures.push(`${count} raw ${raw} encoded ${text}`);
            count++;
        }
    }
    seen.rejectedPairings = count;
    if (exposures.length) seen.result = `exposed PSK after rejected pairings: ${exposures}`;
}
async function rejectedPorts(client) {
    const ports = [0, 65536, 1.5];
    for (const port of ports) await rejects(() => client.dial(port, wait), 'InvalidInputError ERR_TAILCAT_INVALID_PORT');
    return ports.length;
}
// None of these may use up the client's only dial.
async function rejectedOptions(client) {
    const thrown = () => { throw Error('foreign'); };
    const list = [null, 1, 'x', true, {get signal() { return thrown(); }}, {get timeoutMs() { return thrown(); }}];
    for (const options of list) await rejects(() => client.dial(pairing.port, options), 'InvalidInputError ERR_TAILCAT_INVALID_OPTIONS');
    return list.length;
}

// Searches linear memory for the invitation's PSK, decoded and as sent in offer.
function exposed(offer = pairing.offer, heap = new Uint8Array(memory.buffer)) {
    const bytes = decode(pairing.offer);
    if (bytes[74] !== 113) throw Error('unexpected invitation layout');
    const text = new TextEncoder().encode(offer);
    const found = secret => {
        for (let at = -1; (at = heap.indexOf(secret[0], at + 1)) >= 0;) {
            if (secret.every((b, i) => heap[at + i] === b)) return true;
        }
        return false;
    };
    return {raw:found(bytes.subarray(77,109)) || found(bytes.subarray(78,108)),
        text:text.length >= 146 && (found(text.subarray(14,174)) || found(text.subarray(106,146)))};
}

async function exchange(stream, test, seen) {
    const binary = test === 'binary' || test === 'matrix';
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
    if (binary) {
        // Refused inputs must not end the stream, and a call made while options are read wins.
        const hostile = target => new Proxy(target, {get() { throw Error('foreign'); }});
        const refused = 'InvalidInputError ERR_TAILCAT_INVALID_OPTIONS';
        for (const method of ['read', 'write']) {
            await rejects(() => stream[method](hostile(new Uint8Array(1)), wait), refused);
            await rejects(() => stream[method](new Uint8Array(1), {signal:hostile(AbortSignal.timeout(1000))}), refused);
        }
        let inner;
        await rejects(() => stream.finishWriting({get signal() { inner = stream.finishWriting(wait); }}),
            'StreamError ERR_TAILCAT_CAPACITY');
        await inner;
    } else await stream.finishWriting(wait);
    if (binary) {
        await rejects(() => stream.write(request.subarray(0, 1), wait), 'StreamError ERR_TAILCAT_CLOSED');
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

const tests = mode === 'denied' ? [mode,'control'] : mode === 'fresh' || mode === 'matrix' ? [mode,mode] : [mode];
for (const test of tests) {
    if (!identity) {
        identity = Identity.generate();
        const fresh = await step({key:[...identity.publicKey]});
        if (fresh.offer === pairing.offer) throw Error('reused invitation');
        pairing = fresh;
    }
    if (!exposed(pairing.offer, new TextEncoder().encode(pairing.offer)).text) throw Error('encoded PSK search is blind');
    const seen = {mode:test, received:0, reads:0, partial:false, rejected:false};
    const options = {relay:wrong || trusted, approved:test === 'untrusted' || test === 'connect-abort' ? wrong : trusted,
        budget:test === 'queue' ? 32 : 65536};
    if (test === 'cancel') options.signal = AbortSignal.timeout(300);
    if (test === 'connect-abort') {
        options.lateAbort = new AbortController();
        options.signal = options.lateAbort.signal;
    }
    if (test === 'expected-omitted') options.expected = undefined;
    if (test === 'expected-enforced') options.expected = pairing.expected.map(b => b ^ 1);
    const memoryCase = test === 'idle-close' || test === 'dial-invalid';
    const idleAbort = test === 'dial-invalid' ? new AbortController() : undefined;
    if (idleAbort) options.signal = idleAbort.signal;
    let client, stream, failed;
    ended = undefined;
    try {
        if (test === 'connect-abort') {
            const controller = new AbortController();
            const key = Uint8Array.from(pairing.expected);
            key.some = () => { controller.abort(); return true; };
            await rejects(() => Client.connect(pairing.offer, {identity, native:pairing.native,
                relay:wrong, approved:wrong, signal:controller.signal,
                get expected() { controller.abort(); return key; }}), 'AbortError ABORT_ERR');
            // The reviewed defect: an overridden key method aborted after the last signal check.
            const untouched = new AbortController();
            const pin = Uint8Array.from(pairing.expected, b => b ^ 1);
            pin.some = () => { untouched.abort(); return true; };
            await rejects(() => Client.connect(pairing.offer, {identity, native:pairing.native, relay:wrong,
                approved:wrong, signal:untouched.signal, expected:pin}), 'InvalidInputError ERR_TAILCAT_INVALID_KEY');
            if (untouched.signal.aborted) throw Error('caller key method invoked');
            if (sockets.length) throw Error('contact after abort');
        }
        client = await connect(options);
        if (test === 'control' || test === 'dial-invalid') {
            seen.rejectedPorts = await rejectedPorts(client);
            seen.rejectedOptions = await rejectedOptions(client);
        }
        if (memoryCase) {
            // A live session holds the PSK, which proves the search can find it.
            const held = exposed();
            if (!held.raw) throw Error('PSK search found nothing in a live session');
            if (held.text) throw Error('live session retained encoded PSK');
            if (idleAbort) {
                idleAbort.abort();
                if (exposed().raw) throw Error('idle abort retained PSK');
                await rejects(() => client.dial(pairing.port, wait), 'AbortError ABORT_ERR');
            }
            seen.result = 'complete';
        } else {
            stream = await client.dial(pairing.port, wait);
            if (!stream.peerKey.every((b,i) => b === pairing.expected[i])) throw Error('wrong peer');
            await rejects(() => client.dial(pairing.port, wait), 'StreamError ERR_TAILCAT_CAPACITY');
            seen.result = await exchange(stream, test, seen);
        }
    } catch (error) {
        seen.result = outcome(error);
        failed = error;
    }
    if (stream) {
        // A failure ends the stream, so every later call reports it again.
        if (test === 'read-timeout') {
            await rejects(() => stream.read(new Uint8Array(1), wait), seen.result);
            await rejects(() => stream.write(new Uint8Array(1), wait), seen.result);
        }
        // An expired close grace has the class and code of a read timeout, so compare the error itself.
        if (await stream.close(wait).then(() => undefined, error => error) !== failed) seen.result = 'wrong stream close';
    }
    if (await client?.close().catch(error => error)) seen.result = 'wrong client close';
    seen.stage = ended; // Absent when no session started.
    Object.assign(seen, await leftovers());
    if (test === 'unapproved') {
        await rejectedPairings(seen);
        seen.opened += (await leftovers()).opened;
    }
    const {raw, text} = exposed();
    if (raw || text) seen.result = `exposed PSK: raw ${raw}, encoded ${text}`;
    await step({...seen, memory:memory.buffer.byteLength});
    if (test !== 'denied') {
        await identity.close();
        identity = null;
        await step({stage:timers.size ? 'leaked' : 'disposed'});
    }
}

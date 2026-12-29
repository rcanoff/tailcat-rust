import init, { Identity, Probe } from './browser_check.js';
import { pair } from './pairing.js';

const step = async data => {
    const response = await fetch('/step', {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify(data), cache: 'no-store', signal: AbortSignal.timeout(12000),
    });
    if (!response.ok) throw Error('fixture');
    if (response.status !== 204) return response.json();
};

// Browser WebSocket messages need not coincide with DERP frames.
function exchange(session, relay, signal, budget, drive) {
    return new Promise(resolve => {
        const ws = new WebSocket(relay, 'derp');
        ws.binaryType = 'arraybuffer';
        let pending = new Uint8Array(0), tick, closeTimer, result, opened = false;
        const abort = () => finish(signal.reason);
        function finish(reason) {
            if (result) return;
            result = reason;
            clearInterval(tick);
            signal.removeEventListener('abort', abort);
            closeTimer = setTimeout(() => resolve('close-timeout'), 500);
            ws.close();
        }
        function run(action) {
            if (result) return;
            try { action(); } catch (e) { finish(typeof e === 'string' ? e : 'exception'); }
        }
        function pump() {
            session.tick();
            for (let frame; (frame = session.drain());) {
                if (frame.length + ws.bufferedAmount > budget) return finish('capacity');
                ws.send(frame);
            }
            if (drive()) finish('complete');
        }
        ws.onopen = () => run(() => {
            opened = true;
            if (ws.protocol !== 'derp') return finish('protocol');
            tick = setInterval(() => run(pump), 10);
        });
        ws.onmessage = ({data}) => run(() => {
            if (!(data instanceof ArrayBuffer) || data.byteLength + pending.length > 131146) return finish('capacity');
            const bytes = new Uint8Array(pending.length + data.byteLength);
            bytes.set(pending); bytes.set(new Uint8Array(data), pending.length);
            let offset = 0;
            while (bytes.length - offset >= 5) {
                const size = new DataView(bytes.buffer,offset+1,4).getUint32(0);
                if (size > 65568) return finish('capacity');
                if (bytes.length - offset < size + 5) break;
                session.frame(bytes[offset], bytes.subarray(offset+5,offset+5+size));
                offset += size+5;
                pump();
                if (result) return;
            }
            pending = bytes.slice(offset);
        });
        ws.onclose = () => {
            if (!result) finish(opened ? 'interrupted' : 'handshake');
            clearTimeout(closeTimer);
            resolve(result);
        };
        signal.addEventListener('abort', abort, {once:true});
        if (signal.aborted) abort();
    });
}

const wasm = await init();
const probe = Probe.begin();
await new Promise(resolve => setTimeout(resolve, 100));
if (!probe.finish()) throw Error('preflight');
let identity = Identity.generate();
let pairing = await step({key:[...identity.public()]});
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
        try { pair(identity, {...pairing, ...variant}, wrong, wrong).free(); }
        catch (error) { if (error === 'policy') continue; throw error; }
        throw Error('accepted invalid pairing');
    }
    return variants.length;
}
const tests = mode === 'denied' ? [mode,'control'] : mode === 'fresh' ? [mode,mode] : [mode];
for (const test of tests) {
    if (!identity) {
        identity = Identity.generate();
        const fresh = await step({key:[...identity.public()]});
        if (fresh.offer === pairing.offer) throw Error('reused invitation');
        pairing = fresh;
    }
    let observation;
    const relay = wrong || trusted;
    let session;
    const controller = new AbortController();
    const cancel = test === 'cancel';
    const timeout = setTimeout(() => controller.abort(cancel ? 'cancelled' : 'deadline'),cancel ? 300 : 3500);
    try {
        session = pair(identity, pairing, relay, test === 'untrusted' ? wrong : trusted);
        const binary = test === 'binary';
        const request = binary ? Uint8Array.from({length:8193}, (_, i) => (i * 37 + (i >> 8)) & 255)
            : new TextEncoder().encode('ping\n');
        const reply = binary ? request.map(byte => byte ^ 255) : new TextEncoder().encode('pong\n');
        const buffer = new Uint8Array(4096);
        let sent = 0, received = 0, reads = 0, partial = false, rejected = false;
        let cutting = false;
        const result = await exchange(session, relay,
            controller.signal, test === 'queue' ? 32 : 65536, () => {
                if (sent < request.length) {
                    const chunk = request.subarray(sent, sent + 4097);
                    const n = session.write(chunk);
                    partial ||= n > 0 && n < chunk.length;
                    sent += n;
                    if (sent === request.length) {
                        session.finish_writing();
                        if (binary) {
                            try { session.write(request.subarray(0, 1)); }
                            catch (error) {
                                if (error !== 'finished') throw error;
                                rejected = true;
                            }
                        }
                    }
                }
                const n = session.read(buffer);
                if (n === undefined) return false;
                if (n === 0) {
                    if (sent !== request.length || received !== reply.length) throw 'incomplete';
                    return true;
                }
                for (let i = 0; i < n; i++) {
                    if (buffer[i] !== reply[received + i]) throw 'unexpected';
                }
                received += n;
                reads++;
                if (test === 'cancel-read' && received === 5) controller.abort('cancelled');
                if (test === 'interrupt' && received === 2 && !cutting) {
                    cutting = true;
                    step({stage:'cut',received}).catch(() => controller.abort('fixture'));
                }
            });
        observation = {mode:test, result, stage:session.stage(), received, reads,
            partial, rejected, memory:wasm.memory.buffer.byteLength};
    } catch (error) {
        if (error !== 'policy' || test !== 'unapproved') throw error;
        observation = {mode:test, result:error, rejectedPairings:rejectedPairings(),
            memory:wasm.memory.buffer.byteLength};
    } finally { clearTimeout(timeout); session?.free(); }
    await step(observation);
    if (test !== 'denied') {
        identity.free();
        identity = null;
        await step({stage:'disposed'});
    }
}

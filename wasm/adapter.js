import init, { Identity, Probe } from './browser_check.js';

const step = async data => {
    const response = await fetch('/step', {
        method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify(data), cache: 'no-store', signal: AbortSignal.timeout(12000),
    });
    if (!response.ok) throw Error('fixture');
    if (response.status !== 204) return response.json();
};

// Browser WebSocket messages need not coincide with DERP frames.
function exchange(session, relay, approved, signal, budget, drive) {
    if (relay !== approved || !/^wss:\/\/127\.0\.0\.1:\d+\/derp$/.test(relay)) return 'policy';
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
let {mode, offer, wrong} = await step({key:[...identity.public()]});
const trusted = `wss://${location.host}/derp`;
const tests = mode === 'denied' ? [mode,'control'] : mode === 'fresh' ? [mode,mode] : [mode];
for (const test of tests) {
    if (!identity) {
        identity = Identity.generate();
        const fresh = await step({key:[...identity.public()]});
        if (fresh.offer === offer) throw Error('reused invitation');
        offer = fresh.offer;
    }
    let observation;
    const session = identity.start(Uint8Array.from(atob(offer), c => c.charCodeAt(0)));
    const controller = new AbortController();
    const cancel = test === 'cancel';
    const timeout = setTimeout(() => controller.abort(cancel ? 'cancelled' : 'deadline'),cancel ? 300 : 3500);
    try {
        const binary = test === 'binary';
        const request = binary ? Uint8Array.from({length:8193}, (_, i) => (i * 37 + (i >> 8)) & 255)
            : new TextEncoder().encode('ping\n');
        const reply = binary ? request.map(byte => byte ^ 255) : new TextEncoder().encode('pong\n');
        const buffer = new Uint8Array(4096);
        let sent = 0, received = 0, reads = 0, partial = false, rejected = false;
        let cutting = false;
        const result = await exchange(session, wrong || trusted, test === 'untrusted' ? wrong : trusted,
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
    } finally { clearTimeout(timeout); session.free(); }
    await step(observation);
    if (test !== 'denied') {
        identity.free();
        identity = null;
        await step({stage:'disposed'});
    }
}

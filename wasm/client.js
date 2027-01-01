import init, { Identity } from './browser_check.js';
import { checkRelay, invitation, pair } from './pairing.js';
import { regionPolicy } from './regions.js';
export { fetchDerpMap, fastestRegion, RelayError } from './regions.js';

const waitFor = Symbol();
let loading;
async function load() {
    try { await (loading ??= init()); }
    catch { loading = undefined; throw 'wasm-load'; }
}

function policy(timeoutMs, signal, budget) {
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2147483647 ||
        !Number.isInteger(budget) || budget < 1 || budget > 65536 ||
        (signal !== undefined && !(signal instanceof AbortSignal))) throw 'policy';
    if (signal?.aborted) throw 'cancelled';
}

export async function createIdentity() {
    await load();
    let key = Identity.generate(), active;
    return {
        publicKey: key.public(),
        open({region, relay, approved, timeoutMs, signal, budget = 65536, ...service}) {
            if (!key) throw 'closed';
            if (active) throw 'busy';
            policy(timeoutMs, signal, budget);
            ({relay, approved, native:service.native} = regionPolicy(region, relay, approved, service.native));
            const session = pair(key, service, relay, approved);
            try {
                active = connect(session, relay, timeoutMs, signal, budget, () => { active = undefined; });
                return active;
            } catch { session.free(); throw 'handshake'; }
        },
        close() {
            key?.free();
            key = undefined;
            return active?.close();
        },
    };
}

export class Server {
    static async start({region, relay, approved, native, timeoutMs, signal, budget = 65536}) {
        ({relay, approved, native} = regionPolicy(region, relay, approved, native));
        checkRelay(relay, approved);
        await load();
        policy(timeoutMs, signal, budget);
        let key = Identity.generate(), peer, stream;
        const material = new Uint8Array(64);
        crypto.getRandomValues(material.subarray(32));
        function clear() {
            material.fill(0);
            key?.free();
            key = undefined;
        }
        function available() {
            if (!key) throw 'closed';
            if (stream) throw 'busy';
        }
        const publicKey = key.public();
        return {
            get publicKey() { return publicKey.slice(); },
            address() {
                if (!key) throw 'closed';
                return invitation(key, material.subarray(32), native);
            },
            async allow(bytes) {
                available();
                if (!(bytes instanceof Uint8Array) || bytes.length !== 32 || !bytes.some(Boolean)) throw 'peer';
                if (peer && !peer.every((b,i) => b === bytes[i])) throw 'capacity';
                peer = new Uint8Array(bytes);
            },
            async listen(port) {
                available();
                if (!peer) throw 'denied';
                if (!Number.isInteger(port) || port < 1 || port > 65535) throw 'policy';
                policy(timeoutMs, signal, budget);
                const input = material.slice();
                input.set(peer);
                const session = key.listen(input, port);
                try { stream = connect(session, relay, timeoutMs, signal, budget, clear); }
                catch { session.free(); clear(); throw 'handshake'; }
                await stream[waitFor]('register');
                let accepted = false, closed = false;
                return {
                    port,
                    async accept({signal} = {}) {
                        if (closed) throw 'closed';
                        if (accepted) throw 'busy';
                        await stream[waitFor]('accepted', signal);
                        if (closed || !key) throw 'closed';
                        if (accepted) throw 'busy';
                        accepted = true;
                        const {read, write, finishWriting, close} = stream;
                        return {read, write, finishWriting, close, get peerKey() { return peer.slice(); }};
                    },
                    async close() {
                        closed = true;
                        if (!accepted) await stream.close();
                    },
                };
            },
            async close() {
                clear();
                await stream?.close();
            },
        };
    }
}

function connect(session, relay, timeoutMs, signal, budget, release) {
    const ws = new WebSocket(relay, 'derp');
    ws.binaryType = 'arraybuffer';
    let pending = new Uint8Array(0), tick, closeTimer, result, stage, opened = false;
    let reader, writer, settle, waiter;
    const closed = new Promise(resolve => { settle = resolve; });
    const abort = () => finish('cancelled');
    const timer = setTimeout(() => finish('deadline'), timeoutMs);
    function finish(reason) {
        if (result) return;
        result = reason;
        clearInterval(tick);
        clearTimeout(timer);
        signal?.removeEventListener('abort', abort);
        waiter?.reject(reason);
        reader?.reject(reason);
        writer?.reject(reason);
        reader = writer = pending = undefined;
        stage = session.stage();
        session.free();
        session = undefined;
        ws.onopen = ws.onmessage = null;
        closeTimer = setTimeout(() => done('close-timeout'), 500);
        ws.close();
    }
    function done(status) {
        ws.onclose = null;
        clearTimeout(closeTimer);
        release();
        settle(status);
    }
    function run(action) {
        if (result) return;
        try { action(); } catch (e) { finish(typeof e === 'string' ? e : 'transport'); }
    }
    function progress() {
        if (waiter && session.stage() === waiter.target) waiter.resolve();
        if (writer) {
            if (writer.bytes) {
                const n = session.write(writer.bytes);
                if (n) { writer.resolve(n); writer = undefined; }
            } else if (session.finish_writing()) {
                writer.resolve();
                writer = undefined;
            }
        }
        if (reader) {
            const n = session.read(reader.bytes);
            if (n !== undefined) { reader.resolve(n); reader = undefined; }
        }
    }
    function pump() {
        session.tick();
        for (let frame; (frame = session.drain());) {
            if (frame.length + ws.bufferedAmount > budget) return finish('capacity');
            ws.send(frame);
        }
        progress();
    }
    ws.onopen = () => run(() => {
        opened = true;
        if (ws.protocol !== 'derp') return finish('protocol');
        tick = setInterval(() => run(pump), 10);
    });
    // WebSocket messages need not coincide with DERP frames.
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
        finish(opened ? 'interrupted' : 'handshake');
        done(result);
    };
    signal?.addEventListener('abort', abort, {once:true});
    let finished = false;
    function submit(read, bytes, end = false) {
        return new Promise((resolve, reject) => {
            if (result) return reject(result);
            if (read ? reader : writer) return reject('busy');
            if (!read && finished) return reject('finished');
            if (!end && (!(bytes instanceof Uint8Array) || !bytes.length || bytes.length > 65536)) return reject('capacity');
            if (read) reader = {bytes, resolve, reject};
            else { finished = end; writer = {bytes, resolve, reject}; }
            run(progress);
        });
    }
    return {
        [waitFor](target, signal) {
            return new Promise((resolve, reject) => {
                if (result) return reject(result);
                if (waiter) return reject('busy');
                if (signal !== undefined && !(signal instanceof AbortSignal)) return reject('policy');
                if (signal?.aborted) return reject('cancelled');
                const cancel = () => waiter.reject('cancelled');
                function reset() {
                    signal?.removeEventListener('abort', cancel);
                    waiter = undefined;
                }
                waiter = {
                    target,
                    resolve() { reset(); resolve(); },
                    reject(reason) { reset(); reject(reason); },
                };
                signal?.addEventListener('abort', cancel, {once:true});
                run(progress);
            });
        },
        read: bytes => submit(true, bytes),
        write: bytes => submit(false, bytes),
        finishWriting: () => submit(false, undefined, true),
        close() { finish('closed'); return closed; },
        get stage() { return stage ?? session.stage(); },
    };
}

import init, { Identity } from './browser_check.js';
import { pair } from './pairing.js';

let loading;
export async function createIdentity() {
    try { await (loading ??= init()); }
    catch { loading = undefined; throw 'wasm-load'; }
    let key = Identity.generate(), active;
    return {
        publicKey: key.public(),
        open({relay, approved, timeoutMs, signal, budget = 65536, ...service}) {
            if (!key) throw 'closed';
            if (active) throw 'busy';
            if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2147483647 ||
                !Number.isInteger(budget) || budget < 1 || budget > 65536 ||
                (signal !== undefined && !(signal instanceof AbortSignal))) throw 'policy';
            if (signal?.aborted) throw 'cancelled';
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

function connect(session, relay, timeoutMs, signal, budget, release) {
    const ws = new WebSocket(relay, 'derp');
    ws.binaryType = 'arraybuffer';
    let pending = new Uint8Array(0), tick, closeTimer, result, stage, opened = false;
    let reader, writer, settle;
    const closed = new Promise(resolve => { settle = resolve; });
    const abort = () => finish('cancelled');
    const timer = setTimeout(() => finish('deadline'), timeoutMs);
    function finish(reason) {
        if (result) return;
        result = reason;
        clearInterval(tick);
        clearTimeout(timer);
        signal?.removeEventListener('abort', abort);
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
        // Leave headroom for the encrypted TCP window and acknowledgements.
        // Continue draining reads; the next tick retries a pending write.
        if (writer && ws.bufferedAmount <= budget / 4) {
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
        read: bytes => submit(true, bytes),
        write: bytes => submit(false, bytes),
        finishWriting: () => submit(false, undefined, true),
        close() { finish('closed'); return closed; },
        get stage() { return stage ?? session.stage(); },
    };
}

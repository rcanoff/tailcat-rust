import load, {Identity as Key} from './tailcat.js';
import {checkRelay, invitation, pair, validateInvitation as decode} from './pairing.js';
import * as regions from './regions.js';
import {failure, AdmissionError, RelayError, HandshakeError, StreamError} from './errors.mjs';
export {InvalidInputError, RelayError, HandshakeError, AdmissionError, StreamError, TimeoutError, AbortError, WasmLoadError} from './errors.mjs';

const internal = Symbol();
const setup = 10000;
function readOptions(options, read) {
    if (!options || typeof options !== 'object') throw failure('policy');
    try { return read(options); } catch { throw failure('policy'); }
}

function waitOptions(options = {}, fallback, deadline) {
    const {signal, timeoutMs = fallback} = readOptions(options, o =>
        ({signal:o.signal, timeoutMs:deadline === undefined ? o.timeoutMs : deadline}));
    if (signal !== undefined && !(signal instanceof AbortSignal)) throw failure('policy');
    if (timeoutMs !== undefined && (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2147483647)) throw failure('timeout');
    if (signal?.aborted) throw failure('cancelled');
    return {signal, timeoutMs};
}

function waiting({signal, timeoutMs}, start, stop, stage) {
    return new Promise((resolve, reject) => {
        let settled = false, timer;
        function settle(fn, value) {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            signal?.removeEventListener('abort', abort);
            fn(value);
        }
        function interrupt(tag) {
            const error = failure(tag, stage);
            settle(reject, error);
            stop?.(error);
        }
        const abort = () => interrupt('cancelled');
        if (signal?.aborted) return abort();
        signal?.addEventListener('abort', abort, {once:true});
        if (timeoutMs !== undefined) timer = setTimeout(() => interrupt('deadline'), timeoutMs);
        try { start(value => settle(resolve, value), error => settle(reject, error)); }
        catch (error) { settle(reject, failure(error)); }
    });
}

let loading, ready = false;
export async function init(source = new URL('./tailcat_bg.wasm', import.meta.url), options) {
    const wait = waitOptions(options, setup);
    if (ready) return;
    if (!(source instanceof URL || typeof source === 'string' || source instanceof Uint8Array || source instanceof ArrayBuffer)) throw failure('policy');
    if (!loading) {
        const controller = new AbortController();
        const request = {controller, users:0};
        loading = request;
        request.promise = (async () => {
            try {
                const module_or_path = source instanceof URL || typeof source === 'string'
                    ? await fetch(source, {signal:controller.signal}) : source;
                await load({module_or_path});
                ready = true;
            } catch {
                throw failure('wasm-load');
            }
        })();
    }
    const request = loading;
    request.users++;
    try { await waiting(wait, (ok, fail) => request.promise.then(ok, fail)); }
    finally {
        if (--request.users === 0 && loading === request) {
            loading = undefined;
            if (!ready) request.controller.abort();
        }
    }
}
function checked(action) {
    if (!ready) throw failure('wasm-load');
    try { return action(); } catch (error) { throw failure(error); }
}
export function validateInvitation(text) { return checked(() => decode(text)); }
async function discover(action, options = {}, map = false) {
    const url = map ? readOptions(options, o => o.url) : undefined;
    const wait = waitOptions(options, setup);
    try { return await action(map ? {...wait, url} : wait); }
    catch (error) { throw failure(error instanceof regions.RelayError ? error.code : 'invalid-map'); }
}
export function fetchDerpMap(options) { return discover(regions.fetchDerpMap, options, true); }
export function fastestRegion(list, options) { return discover(wait => regions.fastestRegion(list, wait), options); }

const keys = new WeakMap();
function keyOf(identity) {
    const state = keys.get(identity);
    if (!state) throw failure('peer');
    if (!state.key) throw failure('closed');
    return state;
}
function requireKey(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length !== 32 || !bytes.some(Boolean)) throw failure('peer');
}
export class Identity {
    constructor(token, key) {
        if (token !== internal) throw failure('policy');
        keys.set(this, {key});
    }
    static generate() { return new Identity(internal, checked(() => Key.generate())); }
    static fromSecret(bytes) {
        requireKey(bytes);
        return new Identity(internal, checked(() => Key.from_secret(new Uint8Array(bytes))));
    }
    get publicKey() { return keyOf(this).key.public(); }
    exportSecret() { return keyOf(this).key.export_secret(); }
    async close(options) {
        const wait = waitOptions(options, setup);
        const state = keys.get(this);
        state.key?.free();
        state.key = undefined;
        await state.endpoint?.close(wait);
    }
}

function route(options, client) {
    const {identity, region, relay, approved, native, expected, budget = 65536} = readOptions(options, o => {
        if ('udp' in o || 'admission' in o) throw failure('policy');
        const {identity, region, relay, approved, native, expected, budget} = o;
        return {identity, region, relay, approved, native:native && {...native}, expected, budget};
    });
    const wait = waitOptions(options, setup);
    if (!Number.isInteger(budget) || budget < 1 || budget > 65536) throw failure('policy');
    if (region === undefined && (!relay || !approved || !native)) throw failure('policy');
    if (client && expected !== undefined) requireKey(expected);
    const pins = checked(() => {
        const pins = regions.regionPolicy(region, relay, approved, native);
        checkRelay(pins.relay, pins.approved);
        return pins;
    });
    const owner = keyOf(identity === undefined ? Identity.generate() : identity);
    if (owner.endpoint) throw failure('busy');
    return {...pins, expected, owner, generated:identity === undefined, wait, budget};
}
function portNumber(port) {
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw failure('port');
}
const endpoints = new WeakMap();
function active(endpoint) {
    const state = endpoints.get(endpoint);
    if (state.closed) throw failure('closed');
    return state;
}
function release(state) {
    if (state.closed) return;
    state.closed = true;
    state.material?.fill(0);
    state.owner.endpoint = undefined;
    if (state.generated) {
        state.owner.key.free();
        state.owner.key = undefined;
    }
}
class Endpoint {
    constructor(token, state) {
        if (token !== internal) throw failure('policy');
        state.publicKey = state.owner.key.public();
        endpoints.set(this, state);
        state.owner.endpoint = this;
    }
    get publicKey() { return endpoints.get(this).publicKey.slice(); }
    async drain(timeoutMs, options) {
        if (timeoutMs === undefined) throw failure('timeout');
        const wait = waitOptions(options, undefined, timeoutMs);
        await active(this).driver?.drain(wait);
    }
    async close(options) {
        const wait = waitOptions(options, setup);
        const state = endpoints.get(this);
        release(state);
        await state.driver?.close(wait);
    }
}

export class Client extends Endpoint {
    static async connect(offer, options = {}) {
        const state = route(options, true);
        const client = new Client(internal, state);
        try {
            const {session, peerKey} = checked(() => pair(state.owner.key, {offer, expected:state.expected,
                native:state.native}, state.relay, state.approved));
            state.peer = peerKey;
            state.driver = transport(session, state);
            await state.driver.until('idle', state.wait);
            return client;
        } catch (error) {
            release(state);
            throw failure(error);
        }
    }
    async dial(port, options) {
        const state = active(this);
        if (state.used) throw failure('busy');
        portNumber(port);
        const wait = waitOptions(options, setup);
        state.used = true;
        await state.driver.until('established', wait, port);
        return new TailcatStream(internal, state);
    }
}

export class Server extends Endpoint {
    static async start(options = {}) {
        const state = route(options, false);
        state.material = new Uint8Array(64);
        try { crypto.getRandomValues(state.material.subarray(32)); }
        catch { release(state); throw failure('state'); }
        return new Server(internal, state);
    }
    address() {
        const state = active(this);
        return checked(() => invitation(state.owner.key, state.material.subarray(32), state.native));
    }
    async allow(bytes) {
        const state = active(this);
        requireKey(bytes);
        if (state.driver || (state.peer && !state.peer.every((b,i) => b === bytes[i]))) throw failure('capacity', AdmissionError);
        state.peer = new Uint8Array(bytes);
    }
    async revoke(bytes) {
        const state = active(this);
        requireKey(bytes);
        if (!state.peer?.every((b,i) => b === bytes[i])) return;
        state.peer = undefined;
        state.driver?.stop(failure('denied'));
    }
    async listen(port, options) {
        const state = active(this);
        if (state.driver) throw failure('busy');
        if (!state.peer) throw failure('denied');
        portNumber(port);
        const wait = waitOptions(options, setup);
        const input = state.material.slice();
        input.set(state.peer);
        const session = checked(() => state.owner.key.listen(input, port));
        state.driver = transport(session, state);
        await state.driver.until('register', wait);
        return new Listener(internal, state, port);
    }
}

export class Listener {
    #state; #port; #accepted = false; #closed = false;
    constructor(token, state, port) {
        if (token !== internal) throw failure('policy');
        this.#state = state;
        this.#port = port;
    }
    get port() { return this.#port; }
    async accept(options) {
        if (this.#closed) throw failure('closed');
        if (this.#accepted) throw failure('busy');
        await this.#state.driver.until('accepted', waitOptions(options));
        if (this.#closed || this.#state.closed) throw failure('closed');
        if (!this.#state.peer) throw failure('denied');
        if (this.#accepted) throw failure('busy');
        this.#accepted = true;
        return new TailcatStream(internal, this.#state);
    }
    async close(options) {
        const wait = waitOptions(options, setup);
        this.#closed = true;
        if (!this.#accepted) await this.#state.driver.close(wait);
    }
}

export class TailcatStream {
    #driver; #peer;
    constructor(token, state) {
        if (token !== internal) throw failure('policy');
        this.#driver = state.driver;
        this.#peer = state.peer;
    }
    get peerKey() { return this.#peer.slice(); }
    async read(bytes, options) { return this.#driver.submit('read', bytes, waitOptions(options)); }
    async write(bytes, options) { return this.#driver.submit('write', bytes, waitOptions(options)); }
    async finishWriting(options) { await this.#driver.submit('finish', undefined, waitOptions(options)); }
    cancel() { this.#driver.stop(failure('cancelled')); }
    async close(options) { await this.#driver.close(waitOptions(options, setup), true); }
}

function transport(session, {relay, budget, wait}) {
    let ws;
    try { ws = new WebSocket(relay, 'derp'); }
    catch { session.free(); throw failure('handshake'); }
    ws.binaryType = 'arraybuffer';
    let pending = new Uint8Array(0), tick, closeTimer, result, waiter, reader, writer, drainer;
    let stage = RelayError, finished = false, flushed = false, settle;
    const closed = new Promise(resolve => { settle = resolve; });
    const abortIdle = () => stop(failure('cancelled'));
    const leaveIdle = () => wait.signal?.removeEventListener('abort', abortIdle);
    function stop(error) {
        if (result) return;
        result = error;
        leaveIdle();
        clearInterval(tick);
        waiter?.fail(error);
        reader?.fail(error);
        writer?.fail(error);
        if (error.code === 'ERR_TAILCAT_CLOSED') drainer?.ok();
        else drainer?.fail(error);
        reader = writer = waiter = drainer = pending = undefined;
        session.free();
        session = undefined;
        ws.onopen = ws.onmessage = null;
        closeTimer = setTimeout(() => done(failure('close-timeout')), 500);
        ws.close();
    }
    function done(status) {
        ws.onclose = null;
        clearTimeout(closeTimer);
        settle(status);
    }
    function run(action) {
        if (result) return;
        try { action(); } catch (error) { stop(failure(error, stage)); }
    }
    function progress() {
        if (waiter && session.stage() === waiter.target) {
            if (waiter.target === 'accepted' || waiter.target === 'established') stage = StreamError;
            waiter.ok();
            waiter = undefined;
        }
        if (writer) {
            if (writer.bytes) {
                const n = session.write(writer.bytes);
                if (n) { writer.ok(n); writer = undefined; }
            } else if (session.finish_writing()) {
                flushed = true;
                writer.ok();
                writer = undefined;
                drainer?.ok();
                drainer = undefined;
            }
        }
        if (reader) {
            const n = session.read(reader.bytes);
            if (n !== undefined) { reader.ok(n); reader = undefined; }
        }
    }
    function pump() {
        session.tick();
        for (let frame; (frame = session.drain());) {
            if (frame.length + ws.bufferedAmount > budget) return stop(failure('capacity', stage));
            ws.send(frame);
        }
        if (!tick && ['tcp','accepted','established'].includes(session.stage())) tick = setInterval(() => run(pump), 10);
        progress();
    }
    ws.onopen = () => {
        if (ws.protocol !== 'derp') stop(failure('protocol', RelayError));
    };
    // WebSocket messages need not coincide with DERP frames.
    ws.onmessage = ({data}) => run(() => {
        if (!(data instanceof ArrayBuffer) || data.byteLength + pending.length > 131146) return stop(failure('capacity', stage));
        const bytes = new Uint8Array(pending.length + data.byteLength);
        bytes.set(pending); bytes.set(new Uint8Array(data), pending.length);
        let offset = 0;
        while (bytes.length - offset >= 5) {
            const size = new DataView(bytes.buffer,offset+1,4).getUint32(0);
            if (size > 65568) return stop(failure('capacity', stage));
            if (bytes.length - offset < size + 5) break;
            session.frame(bytes[offset], bytes.subarray(offset+5,offset+5+size));
            offset += size+5;
            pump();
            if (result) return;
        }
        pending = bytes.slice(offset);
    });
    ws.onclose = () => { stop(failure('interrupted', stage)); done(result); };
    return {
        stop,
        until(target, wait, port) {
            if (result) throw result;
            if (waiter) throw failure('busy');
            return waiting(wait, (ok, fail) => {
                waiter = {target, ok, fail};
                run(() => {
                    if (port !== undefined) {
                        leaveIdle();
                        stage = HandshakeError;
                        session.dial(port);
                        pump();
                    } else {
                        if (target === 'idle') wait.signal?.addEventListener('abort', abortIdle, {once:true});
                        progress();
                    }
                });
            }, error => {
                waiter = undefined;
                if (target !== 'accepted') stop(error);
            }, port === undefined ? undefined : HandshakeError);
        },
        submit(kind, bytes, wait) {
            if (result) throw result;
            const read = kind === 'read';
            if (read ? reader : writer) throw failure('busy');
            if (!read && finished) throw failure('finished');
            if (kind !== 'finish' && (!(bytes instanceof Uint8Array) || !bytes.length || bytes.length > 65536)) throw failure('capacity');
            return waiting(wait, (ok, fail) => {
                if (read) reader = {bytes, ok, fail};
                else { finished = kind === 'finish'; writer = {bytes, ok, fail}; }
                run(progress);
            }, stop);
        },
        drain(wait) {
            if (flushed || result?.code === 'ERR_TAILCAT_CLOSED' || (!tick && !result)) return;
            if (result) throw result;
            if (drainer) throw failure('busy');
            return waiting(wait, (ok, fail) => { drainer = {ok, fail}; }, () => { drainer = undefined; });
        },
        async close(wait, stream = false) {
            stop(failure('closed'));
            const status = await waiting(wait, ok => closed.then(ok));
            if (status !== result || (stream && status.code !== 'ERR_TAILCAT_CLOSED')) throw status;
        },
    };
}

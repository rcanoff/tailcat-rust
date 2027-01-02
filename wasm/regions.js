const limit = 1 << 20;
const probeLimitMs = 3000;
const maxRegions = 256, maxNodes = 64;
const defaultMap = 'https://tailcat.dev/derpmap.json';

export class RelayError extends Error {
    constructor(code) {
        super(code);
        this.name = 'RelayError';
        this.code = code;
    }
}

function requireValid(ok) {
    if (!ok) throw new RelayError('invalid-map');
}

function label(value) {
    return value === undefined || (typeof value === 'string' && value.length <= 256 && value.isWellFormed());
}

export function host(value) {
    return typeof value === 'string' && value.length <= 253 &&
        value.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)) &&
        new URL(`https://${value}`).hostname === value.toLowerCase();
}

function canonical({RegionID, RegionCode, RegionName, Nodes}, check) {
    check?.();
    requireValid(Number.isSafeInteger(RegionID) && RegionID > 0 && label(RegionCode) && label(RegionName));
    requireValid(Array.isArray(Nodes) && Nodes.length <= maxNodes);
    let native;
    const nodes = Nodes.map(node => {
        const {HostName:h, Name, RegionID:id = 0, CertName:t = '', IPv4:v4 = '', IPv6:v6 = '',
            STUNPort:s = 0, DERPPort:d = 0, STUNOnly = false, InsecureForTests = false} = node;
        check?.();
        requireValid(host(h) && label(Name) && Number.isSafeInteger(id) &&
            typeof STUNOnly === 'boolean' && InsecureForTests === false &&
            Number.isInteger(d) && d >= 0 && d <= 65535 && Number.isInteger(s) && s >= -1 && s <= 65535 &&
            (t === '' || host(t) || (typeof t === 'string' && /^sha256-raw:[0-9a-fA-F]{64}$/.test(t))) &&
            (v4 === '' || v4 === 'none' || (typeof v4 === 'string' && v4.length <= 15 && /^\d+(?:\.\d+){3}$/.test(v4) && host(v4))) &&
            (v6 === '' || v6 === 'none' || (typeof v6 === 'string' && v6.length <= 45 && /^[a-f0-9:.]+$/i.test(v6) && new URL(`https://[${v6}]`).hostname)) &&
            !(v4 === 'none' && v6 === 'none'));
        if (!STUNOnly && !native) native = {h,t,4:v4,6:v6,s,d};
        // Preserve omitted fields, not unknown map extensions or input key order.
        return {Name, RegionID:node.RegionID, HostName:h, CertName:node.CertName, IPv4:node.IPv4,
            IPv6:node.IPv6, STUNPort:node.STUNPort, DERPPort:node.DERPPort,
            InsecureForTests:node.InsecureForTests, STUNOnly:node.STUNOnly};
    });
    requireValid(native);
    const relay = new URL(`wss://${native.h}:${native.d || 443}/derp`).href;
    const region = JSON.stringify({RegionID, RegionCode, RegionName, Nodes:nodes});
    return {region, native, relay};
}

function parseRegion(text, check) {
    requireValid(typeof text === 'string' && text.length <= limit);
    const selected = canonical(JSON.parse(text), check);
    requireValid(text === selected.region);
    return selected;
}

// The independently selected region replaces the three explicit relay pins.
export function regionPolicy(region, relay, approved, native) {
    if (region === undefined) return {relay, approved, native};
    if (native !== undefined) throw 'policy';
    let selected;
    try { selected = parseRegion(region); } catch { throw 'region'; }
    if ((relay !== undefined && relay !== selected.relay) ||
        (approved !== undefined && approved !== selected.relay)) throw 'policy';
    return {native:selected.native, relay:selected.relay, approved:selected.relay};
}

// Captured so that a caller's signal is never asked for its own properties.
export const isAborted = Function.prototype.call.bind(Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get);
const listen = Function.prototype.call.bind(EventTarget.prototype.addEventListener);
const unlisten = Function.prototype.call.bind(EventTarget.prototype.removeEventListener);
export function subscribe(signal, listener) {
    if (signal !== undefined) listen(signal, 'abort', listener, {once:true});
}
// Cleanup must always finish, so a listener that cannot be removed is ignored.
export function unsubscribe(signal, listener) {
    try { if (signal !== undefined) unlisten(signal, 'abort', listener); } catch {}
}

async function bounded({signal, timeoutMs = 10000, started = performance.now()}, run) {
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2147483647) throw new RelayError('policy');
    const controller = new AbortController();
    const end = started + timeoutMs;
    function check() {
        controller.signal.throwIfAborted();
        if (performance.now() >= end) throw new RelayError('deadline');
    }
    const cancel = () => controller.abort(new RelayError('cancelled'));
    // Runs once the input is valid, just before the first contact.
    function begin() {
        if (signal !== undefined && isAborted(signal)) cancel();
        check();
    }
    subscribe(signal, cancel);
    const timer = setTimeout(() => controller.abort(new RelayError('deadline')), timeoutMs);
    try {
        const result = await run(controller.signal, check, begin);
        check();
        return result;
    } catch (error) {
        check();
        throw error instanceof RelayError ? error : new RelayError('invalid-map');
    } finally {
        clearTimeout(timer);
        unsubscribe(signal, cancel);
        controller.abort();
    }
}

export async function fetchDerpMap({url = defaultMap, ...options} = {}) {
    return bounded(options, async (signal, check, begin) => {
        const address = new URL(url);
        requireValid(address.protocol === 'https:' && !address.username && !address.password);
        begin();
        const response = await fetch(address, {signal, redirect:'error', credentials:'omit', cache:'no-store', referrerPolicy:'no-referrer'});
        requireValid(response.ok && response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() === 'application/json');
        const reader = response.body.getReader();
        const decoder = new TextDecoder('utf-8', {fatal:true});
        let size = 0, text = '';
        for (;;) {
            const {done, value} = await reader.read();
            check();
            if (done) break;
            size += value.byteLength;
            requireValid(size <= limit);
            text += decoder.decode(value, {stream:true});
        }
        const {Regions} = JSON.parse(text + decoder.decode());
        check();
        requireValid(Regions && typeof Regions === 'object' && !Array.isArray(Regions));
        const entries = Object.entries(Regions);
        requireValid(entries.length && entries.length <= maxRegions);
        return entries.map(([id, region]) => {
            requireValid(String(region.RegionID) === id);
            return canonical(region, check).region;
        });
    });
}

const greeting = [1,0,0,0,40,68,69,82,80,240,159,148,145];
function probe(relay, signal) {
    return new Promise(resolve => {
        const start = performance.now();
        let ws;
        try { ws = new WebSocket(relay, 'derp'); }
        catch { resolve(Infinity); return; }
        ws.binaryType = 'arraybuffer';
        const timer = setTimeout(fail, probeLimitMs);
        function finish(ms) {
            clearTimeout(timer);
            signal.removeEventListener('abort', fail);
            ws.onmessage = ws.onerror = ws.onclose = null;
            ws.close();
            resolve(ms);
        }
        function fail() { finish(Infinity); }
        signal.addEventListener('abort', fail);
        ws.onerror = ws.onclose = fail;
        ws.onmessage = ({data}) => {
            if (ws.protocol !== 'derp' || data.byteLength !== 45) return fail();
            const frame = new Uint8Array(data);
            if (!greeting.every((b,i) => frame[i] === b) || !frame.subarray(greeting.length).some(Boolean)) return fail();
            const elapsed = performance.now() - start;
            finish(elapsed < probeLimitMs ? elapsed : Infinity);
        };
    });
}

export function snapshotRegions(list) {
    if (!Array.isArray(list)) return undefined;
    const length = list.length;
    if (!Number.isInteger(length) || length < 0 || length > maxRegions) return undefined;
    const copy = [];
    for (let i = 0; i < length; i++) copy.push(list[i]);
    return copy;
}

export async function fastestRegion(regions, options = {}) {
    return bounded(options, async (signal, check, begin) => {
        requireValid(Array.isArray(regions) && regions.length <= maxRegions);
        const candidates = regions.map(region => {
            check();
            return parseRegion(region, check);
        });
        begin();
        let next = 0, best = Infinity, winner;
        async function worker() {
            while (!signal.aborted && next < candidates.length) {
                const {region, relay} = candidates[next++];
                check();
                const ms = await probe(relay, signal);
                if (ms < best) { best = ms; winner = region; }
            }
        }
        await Promise.all(Array.from({length:Math.min(4, candidates.length)}, worker));
        if (!winner) throw new RelayError('unavailable');
        return winner;
    });
}

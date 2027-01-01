const limit = 8 << 20;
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

function host(value) {
    return typeof value === 'string' && value.length <= 253 &&
        value.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)) &&
        new URL(`https://${value}`).hostname === value.toLowerCase();
}

function target(region, check) {
    check?.();
    requireValid(Number.isSafeInteger(region.RegionID) && region.RegionID > 0 && Array.isArray(region.Nodes));
    requireValid(region.Nodes.length <= maxNodes);
    for (const label of [region.RegionCode, region.RegionName]) {
        requireValid(label === undefined || typeof label === 'string');
    }
    let native;
    for (const {HostName:h, Name = '', RegionID = 0, CertName:t = '', IPv4:v4 = '', IPv6:v6 = '',
        STUNPort:s = 0, DERPPort:d = 0, STUNOnly = false, InsecureForTests = false} of region.Nodes) {
        check?.();
        requireValid(host(h) && typeof Name === 'string' && Number.isSafeInteger(RegionID) &&
            typeof STUNOnly === 'boolean' && InsecureForTests === false &&
            Number.isInteger(d) && d >= 0 && d <= 65535 && Number.isInteger(s) && s >= -1 && s <= 65535 &&
            (t === '' || host(t) || (typeof t === 'string' && /^sha256-raw:[0-9a-fA-F]{64}$/.test(t))) &&
            (v4 === '' || v4 === 'none' || (typeof v4 === 'string' && /^\d+(?:\.\d+){3}$/.test(v4) && host(v4))) &&
            (v6 === '' || v6 === 'none' || (typeof v6 === 'string' && /^[a-f0-9:.]+$/i.test(v6) && new URL(`https://[${v6}]`).hostname)) &&
            !(v4 === 'none' && v6 === 'none'));
        if (!STUNOnly && !native) native = {h,t,4:v4,6:v6,s,d};
    }
    requireValid(native);
    const relay = new URL(`wss://${native.h}:${native.d || 443}/derp`).href;
    return {native, relay};
}

// The independently selected region replaces the three explicit relay pins.
export function regionPolicy(region, relay, approved, native) {
    if (region === undefined) return {relay, approved, native};
    try {
        requireValid(typeof region === 'string' && region.length <= limit && native === undefined);
        const selected = target(JSON.parse(region));
        requireValid((relay === undefined || relay === selected.relay) &&
            (approved === undefined || approved === selected.relay));
        return {...selected, approved:selected.relay};
    } catch { throw 'policy'; }
}

async function bounded({signal, timeoutMs = 10000}, run) {
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 2147483647 ||
        (signal !== undefined && !(signal instanceof AbortSignal))) throw new RelayError('policy');
    if (signal?.aborted) throw new RelayError('cancelled');
    const controller = new AbortController();
    const end = performance.now() + timeoutMs;
    function check() {
        controller.signal.throwIfAborted();
        if (performance.now() >= end) throw new RelayError('deadline');
    }
    const cancel = () => controller.abort(new RelayError('cancelled'));
    const timer = setTimeout(() => controller.abort(new RelayError('deadline')), timeoutMs);
    signal?.addEventListener('abort', cancel);
    try {
        const result = await run(controller.signal, check);
        check();
        return result;
    } catch (error) {
        check();
        throw error instanceof RelayError ? error : new RelayError('invalid-map');
    } finally {
        clearTimeout(timer);
        signal?.removeEventListener('abort', cancel);
        controller.abort();
    }
}

export async function fetchDerpMap({url = defaultMap, ...options} = {}) {
    return bounded(options, async (signal, check) => {
        const address = new URL(url);
        requireValid(address.protocol === 'https:' && !address.username && !address.password);
        check();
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
            target(region, check);
            requireValid(String(region.RegionID) === id);
            return JSON.stringify(region);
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
        const timer = setTimeout(fail, 3000);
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
            finish(performance.now() - start);
        };
    });
}

export async function fastestRegion(regions, options = {}) {
    return bounded(options, async (signal, check) => {
        requireValid(Array.isArray(regions) && regions.length <= maxRegions);
        const candidates = regions.map(region => {
            check();
            requireValid(typeof region === 'string' && region.length <= limit);
            return {region, relay:target(JSON.parse(region), check).relay};
        });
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

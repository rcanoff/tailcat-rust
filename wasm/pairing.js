import {ApprovedNode} from './browser_check.js';
import {host} from './regions.js';

const requirePair = ok => { if (!ok) throw 'policy'; };

export function checkRelay(relay, approved) {
    requirePair(typeof relay === 'string' && relay === approved && relay.startsWith('wss://'));
    let url;
    try { url = new URL(relay); } catch { throw 'policy'; }
    requirePair(url.origin + '/derp' === relay && url.port !== '0');
}

// A missing approved field matches only an omitted wire field, not an
// explicitly supplied empty string or zero.
function node(native, decoding = false) {
    requirePair(native?.h);
    let omitted = 0;
    const values = Array.from('ht46sd', (name, i) => {
        const value = native[name];
        const port = i >= 4;
        if (decoding && !value && value !== (port ? 0 : '')) {
            omitted |= 1 << i;
            return port ? 0 : '';
        }
        requirePair(port ? Number.isInteger(value) && value >= (name === 's' ? -1 : 0) && value <= 65535
            : typeof value === 'string' && value.length <= 65536);
        return value;
    });
    return {approved:new ApprovedNode(...values), omitted};
}

export function invitation(identity, psk, native) {
    try { requirePair(host(native?.h)); } catch { throw 'policy'; }
    return node(native).approved.invitation(identity, new Uint8Array(psk));
}

export function pair(identity, {offer, expected, port, native}, relay, approved) {
    requirePair(Number.isInteger(port) && port > 0 && port <= 65535 && native);
    checkRelay(relay, approved);
    requirePair(typeof offer === 'string' && offer.length <= 2 + Math.ceil(65536 * 4 / 3)
        && offer.startsWith('tc') && expected?.length === 32);
    const material = new Uint8Array(64);
    const encoded = new TextEncoder().encode(offer);
    try {
        const pin = node(native, true);
        const present = pin.approved.decode(encoded, material);
        requirePair(!(present & pin.omitted) && material.subarray(0,32).every((b,i) => b === expected[i]));
        return identity.start(material, port);
    } finally { encoded.fill(0); material.fill(0); }
}

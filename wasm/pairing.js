import {ApprovedNode, validate_invitation} from './tailcat.js';
import {host} from './regions.js';

const requirePair = (ok, code = 'policy') => { if (!ok) throw code; };

export function checkRelay(relay, approved) {
    requirePair(typeof relay === 'string' && relay.startsWith('wss://'));
    let url;
    try { url = new URL(relay); } catch { throw 'policy'; }
    requirePair(url.origin + '/derp' === relay && url.port !== '0');
    requirePair(relay === approved, 'unapproved');
}

// Callers wipe the result.
function encode(offer) {
    requirePair(typeof offer === 'string' && offer.length <= 2 + Math.ceil(65536 * 4 / 3)
        && offer.startsWith('tc'), 'offer');
    return new TextEncoder().encode(offer);
}

// Names the invited server without trusting it or approving its relay.
export function validateInvitation(text) {
    const encoded = encode(text);
    try { return validate_invitation(encoded); } finally { encoded.fill(0); }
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

// Runs before any contact. Without expected, possession of the offer is the
// only evidence for the returned peerKey. ready runs once every input is valid
// and may throw to prevent the session.
export function pair(identity, {offer, expected, native}, relay, approved, ready) {
    requirePair(native && (expected === undefined || expected?.length === 32));
    checkRelay(relay, approved);
    const pin = node(native, true);
    const encoded = encode(offer);
    const material = new Uint8Array(64);
    try {
        const present = pin.approved.decode(encoded, material);
        requirePair(!(present & pin.omitted), 'unapproved');
        const peerKey = material.slice(0, 32);
        requirePair(!expected || peerKey.every((b, i) => b === expected[i]), 'peer');
        ready?.();
        return {session:identity.start(material), peerKey};
    } finally { encoded.fill(0); material.fill(0); }
}

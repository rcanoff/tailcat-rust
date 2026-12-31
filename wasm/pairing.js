// Copyright (c) 2020 Tailscale Inc & contributors.
// SPDX-License-Identifier: BSD-3-Clause
// CompactAddress subset adapted from src/protocol.rs; see README and NOTICE.
const encoding = {alphabet:'base64url', omitPadding:true};
const requirePair = ok => { if (!ok) throw 'policy'; };

// Only definite-length compact maps, one private region and one approved node.
// No recursion or allocation based on declared CBOR lengths.
function decode(offer, expected, native) {
    requirePair(typeof offer === 'string' && offer.length <= 2 + Math.ceil(65536 * 4 / 3)
        && offer.startsWith('tc'));
    const text = offer.slice(2);
    let bytes;
    try { bytes = Uint8Array.fromBase64(text, encoding); } catch { throw 'policy'; }
    requirePair(bytes.toBase64(encoding) === text);
    let pos = 0;
    function size(type) {
        const head = bytes[pos++];
        requirePair(head !== undefined && (head >> 5) === type);
        const n = head & 31;
        if (n < 24) return n;
        requirePair(n <= 26);
        let value = 0;
        for (let i = 0; i < 1 << (n - 24); i++) value = value * 256 + bytes[pos++];
        requirePair(value >= [24, 256, 65536][n - 24]);
        return value;
    }
    function fields(allowed, read) {
        const count = size(5);
        requirePair(count <= allowed.length);
        let seen = '';
        for (let i = 0; i < count; i++) {
            requirePair(size(3) === 1);
            const name = String.fromCharCode(bytes[pos++]);
            requirePair(allowed.includes(name) && !seen.includes(name));
            seen += name;
            read(name);
        }
        return seen;
    }
    function region() {
        requirePair(size(4) === 1 && size(5) === 1);
        requirePair(size(3) === 1 && bytes[pos++] === 0x4e && size(4) === 1); // N
        const names = 'ht46sd';
        const seen = fields(names, name => {
            const value = native[name];
            if (name === 's' || name === 'd') {
                const port = bytes[pos] === 0x20 ? -1 - size(1) : size(0);
                requirePair(port === value && port <= 65535 && (name === 's' || port >= 0));
            } else {
                requirePair(typeof value === 'string' && value.length <= 65536);
                const encoded = new TextEncoder().encode(value);
                requirePair(size(3) === encoded.length && encoded.every(b => b === bytes[pos++]));
            }
        });
        requirePair(native.h && [...names].every(name => seen.includes(name) || !native[name]));
    }
    const keys = {};
    const seen = fields('pkqry', name => {
        if (name === 'r') return region();
        if (name === 'y') return requirePair(bytes[pos++] === 0xf4);
        requirePair(size(2) === 32 && pos + 32 <= bytes.length);
        keys[name] = bytes.subarray(pos, pos + 32);
        requirePair(keys[name].some(Boolean));
        pos += 32;
    });
    requirePair(pos === bytes.length && seen.includes('r') && keys.p && keys.k && keys.q
        && expected?.length === 32 && keys.p.every((b, i) => b === expected[i])
        && keys.k.some((b, i) => b !== keys.p[i]));
    const material = new Uint8Array(64);
    material.set(keys.p);
    material.set(keys.q, 32);
    return material;
}

export function pair(identity, {offer, expected, port, native}, relay, approved) {
    requirePair(Number.isInteger(port) && port > 0 && port <= 65535 && native
        && typeof relay === 'string' && relay === approved && relay.startsWith('wss://'));
    let url;
    try { url = new URL(relay); } catch { throw 'policy'; }
    requirePair(url.origin + '/derp' === relay && url.port !== '0');
    const material = decode(offer, expected, native);
    try { return identity.start(material, port); } finally { material.fill(0); }
}

// Hostnames from https://tailcat.dev/derpmap.json. Only these entries may be
// selected by a room; never dial a URL taken from an invitation or fragment.
export const relays = new Map([
  ['301', {city:'New York', host:'tc301a.ipn.dev'}],
  ['302', {city:'San Francisco', host:'tc302a.ipn.dev'}],
  ['303', {city:'Frankfurt', host:'tc303a.ipn.dev'}],
  ['304', {city:'Tokyo', host:'tc304a.ipn.dev'}],
]);

export function endpoint({host, port = 443}) {
  const relay = `wss://${host}${port === 443 ? '' : ':' + port}/derp`;
  return {relay, native:{h:host,t:'',4:'',6:'',s:0,d:port}};
}

// Race TLS + WebSocket negotiation, without registering a Tailcat identity.
// The first approved endpoint to negotiate DERP wins for this room only.
export function fastestRelay(signal) {
  return new Promise(resolve => {
    const probes = new Set();
    const timer = setTimeout(() => finish(null), 5000);
    const cancel = () => finish(null);
    function finish(id) {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
      for (const ws of probes) {
        ws.onopen = ws.onclose = null;
        ws.close();
      }
      probes.clear();
      resolve(id);
    }
    if (signal.aborted) return cancel();
    signal.addEventListener('abort', cancel);
    for (const [id, node] of relays) {
      let ws;
      try { ws = new WebSocket(endpoint(node).relay, 'derp'); }
      catch { continue; }
      probes.add(ws);
      ws.onopen = () => {
        if (ws.protocol === 'derp') finish(id);
        else ws.close();
      };
      ws.onclose = () => {
        probes.delete(ws);
        if (!probes.size) finish(null);
      };
    }
    if (!probes.size) finish(null);
  });
}

// CompactAddress (src/protocol.rs): {p, k, q, r:[{N:[{h,d}]}]}.
// This fixed shape only encodes the pinned ASCII hosts, never arbitrary input.
export function invitation(identity, psk, {h, d}) {
  const host = new TextEncoder().encode(h);
  if (host.length > 23 || d < 256 || d > 65535) throw Error('relay');
  const bytes = Uint8Array.of(0xa4,
    0x61, 0x70, 0x58, 32, ...identity.public(),
    0x61, 0x6b, 0x58, 32, ...identity.disco(),
    0x61, 0x71, 0x58, 32, ...psk,
    0x61, 0x72, 0x81, 0xa1, 0x61, 0x4e, 0x81, 0xa2,
    0x61, 0x68, 0x60 + host.length, ...host,
    0x61, 0x64, 0x19, d >> 8, d & 255);
  try { return 'tc' + bytes.toBase64({alphabet:'base64url', omitPadding:true}); }
  finally { bytes.fill(0); }
}

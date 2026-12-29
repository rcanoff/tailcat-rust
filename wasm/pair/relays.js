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

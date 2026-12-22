// Started by TestNodeEndpoints in interop/go/node_test.go, which counts the
// connections to both of its private relays. Stdin holds one region per line.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { inspect } from 'node:util';
import { Client, Identity, Server, validateInvitation } from 'tailcat-napi';

const marker = 'private-marker-that-no-error-may-repeat';
const secrets = [marker];

/** Registers a credential that no error or handle may disclose. */
function hide(value) {
  if (typeof value === 'string') secrets.push(...value.match(/.{32}/g));
  else secrets.push(value.toString('hex'), value.toString('base64'), value.join(','));
  return value;
}

function conceals(name, value) {
  const text = (inspect(value, { showHidden: true, depth: null }) + JSON.stringify(value)).replace(/\s/g, '');
  assert(!secrets.some((secret) => text.includes(secret)), `${name}: a credential is disclosed`);
}

/** Go logs these lines, so they must contain fixed text only. */
const note = (text) => console.error(`# ${text}`);

async function rejects(name, code, operation) {
  let error;
  try {
    await operation();
  } catch (caught) {
    error = caught;
  }
  assert(error instanceof Error, `${name}: expected an error`);
  assert(error.code === code, `${name}: expected ${code}`);
  conceals(name, error);
  return error;
}

async function aborts(name, operation) {
  const error = await rejects(name, 'ABORT_ERR', operation);
  assert(error.name === 'AbortError', `${name}: expected an AbortError`);
}

/**
 * A signal that aborts at the last moment: the call has succeeded and stopped
 * listening, but its caller does not have the result yet.
 */
function lateAbort() {
  const controller = new AbortController();
  const { signal } = controller;
  signal.removeEventListener = (...args) => {
    AbortSignal.prototype.removeEventListener.apply(signal, args);
    queueMicrotask(() => controller.abort(new Error(marker)));
  };
  return signal;
}

function identity() {
  const created = Identity.generate();
  hide(created.exportSecret());
  return created;
}

const invalidOptions = {
  'null options': null,
  'unknown option': { Admission: 'any' },
  'text options': 'any',
  'null UDP mode': { udp: null },
  'boolean UDP mode': { udp: false },
  'unknown UDP mode': { udp: 'off' },
  'null signal': { signal: null },
  'imitation signal': { signal: { aborted: false } },
};
const invalidAdmission = {
  'null admission': { admission: null },
  'boolean admission': { admission: true },
  'unknown admission': { admission: 'Any' },
  'list admission': { admission: ['any'] },
};
const invalidIdentities = {
  'null identity': null,
  'secret as identity': Buffer.alloc(32, 0x40),
  'imitation identity': Object.create(Identity.prototype),
};
/** Reports ordinary 32-byte memory, whatever it really holds. */
class DisguisedKey extends Uint8Array {
  get buffer() { return new ArrayBuffer(32); }
  get length() { return 32; }
  get byteLength() { return 32; }
}
const invalidKeys = {
  'short key': Buffer.alloc(31, 1),
  'zero key': Buffer.alloc(32),
  'shared key': new Uint8Array(new SharedArrayBuffer(32)).fill(1),
  'disguised shared key': new DisguisedKey(new SharedArrayBuffer(32)).fill(1),
  'disguised long key': new DisguisedKey(33).fill(1),
  'text key': '1'.repeat(32),
  'missing key': undefined,
};
const invalidTimeouts = [0, -1, 1.5, NaN, Infinity, 2 ** 31, '5', null, undefined];
const invalidPorts = [-1, 1.5, 65536, NaN, Infinity, '80', null, undefined];

/** Every call here must fail before it contacts the relay that Go counts. */
async function checkRejectedBeforeContact(region) {
  const [relay] = region.Nodes;
  const spare = { ...relay, Name: 'spare', IPv4: '127.0.0.2' };
  const nodes = (...Nodes) => JSON.stringify({ ...region, Nodes });
  const trusted = nodes(relay, spare);

  const server = await Server.start({ region: trusted, udp: 'disabled' });
  const invitation = hide(server.address());
  await server.close();

  for (const [name, untrusted] of Object.entries({
    'missing trust': undefined,
    'extra relay in the invitation': nodes(relay),
    'extra relay in the trusted region': nodes(relay, spare, spare),
    'relay order': nodes(spare, relay),
    'certificate pin': nodes({ ...relay, CertName: `sha256-raw:${'00'.repeat(32)}` }, spare),
    'missing certificate pin': nodes({ ...relay, CertName: '' }, spare),
    'IPv4 override': nodes({ ...relay, IPv4: '127.0.0.3' }, spare),
    'IPv6 override': nodes({ ...relay, IPv6: '::1' }, spare),
    'host name': nodes({ ...relay, HostName: 'localhost' }, spare),
    'relay port': nodes({ ...relay, DERPPort: relay.DERPPort ^ 1 }, spare),
    'STUN port': nodes({ ...relay, STUNPort: relay.STUNPort ^ 1 }, spare),
  })) {
    const options = untrusted === undefined ? {} : { region: untrusted };
    await rejects(name, 'ERR_TAILCAT_UNAPPROVED_RELAY', () => Client.connect(invitation, options));
  }

  const fixtures = JSON.parse(readFileSync(new URL('../../interop/fixtures/addresses.json', import.meta.url), 'utf8'));
  const named = (name) => fixtures.find(({ Name }) => Name === name).Go;
  await rejects('region for a map invitation', 'ERR_TAILCAT_UNAPPROVED_RELAY', () =>
    Client.connect(named('region-id'), { region: trusted }));

  const both = (name, code, options) => Promise.all([
    rejects(`connect with ${name}`, code, () => Client.connect(invitation, options)),
    rejects(`start with ${name}`, code, () => Server.start(options)),
  ]);
  for (const [name, value] of Object.entries({
    'null value': null,
    'parsed value': region,
    'null text': 'null',
    'malformed text': `{"${marker}`,
    'trailing text': `${trusted}{}`,
  })) {
    await both(`a region with ${name}`, 'ERR_TAILCAT_INVALID_REGION', { region: value });
  }
  // A server validates its own region. A client only compares a readable region
  // with the invitation, whose relays are valid, so these can never match.
  for (const [name, value] of Object.entries({
    'no relays': nodes(),
    'an unverified relay': nodes({ ...relay, InsecureForTests: true }),
    'an invalid relay port': nodes({ ...relay, DERPPort: 65536 }),
    'an invalid certificate pin': nodes({ ...relay, CertName: `sha256-raw:${marker}` }),
  })) {
    await rejects(`start with ${name}`, 'ERR_TAILCAT_INVALID_REGION', () => Server.start({ region: value }));
    await rejects(`connect with ${name}`, 'ERR_TAILCAT_UNAPPROVED_RELAY', () => Client.connect(invitation, { region: value }));
  }
  for (const [name, options] of Object.entries(invalidOptions)) {
    const merged = options?.constructor === Object ? { region: trusted, ...options } : options;
    await both(name, 'ERR_TAILCAT_INVALID_OPTIONS', merged);
  }
  for (const [name, options] of Object.entries(invalidAdmission)) {
    await rejects(name, 'ERR_TAILCAT_INVALID_OPTIONS', () => Server.start({ region: trusted, ...options }));
  }
  for (const [name, value] of Object.entries(invalidIdentities)) {
    await both(name, 'ERR_TAILCAT_INVALID_KEY', { region: trusted, identity: value });
  }

  for (const [name, code, value] of [
    ['truncated invitation', 'ERR_TAILCAT_INVALID_ADDRESS', invitation.slice(0, -8)],
    ['invitation bytes', 'ERR_TAILCAT_INVALID_ADDRESS', Buffer.from(invitation)],
    ['invitation without a PSK', 'ERR_TAILCAT_PSK_REQUIRED', named('no-psk')],
    ['hybrid invitation', 'ERR_TAILCAT_UNSUPPORTED_HYBRID', named('hybrid')],
  ]) {
    await rejects(name, code, () => Client.connect(value, { region: trusted }));
  }

  const throwing = { region: trusted, get udp() { throw new Error(marker); } };
  await both('a throwing option', 'ERR_TAILCAT_INVALID_OPTIONS', throwing);
  await both('inherited options', 'ERR_TAILCAT_INVALID_OPTIONS', Object.create({ admission: 'any' }));

  const shadowed = AbortSignal.abort(new Error(marker));
  Object.defineProperty(shadowed, 'aborted', { value: false });
  for (const [name, signal] of Object.entries({ aborted: AbortSignal.abort(new Error(marker)), shadowed })) {
    await aborts(`connect with an ${name} signal`, () => Client.connect(invitation, { region: trusted, signal }));
    await aborts(`start with an ${name} signal`, () => Server.start({ region: trusted, signal }));
  }
}

/** Aborts a start whose relay accepts the connection but never answers. */
async function checkAbortedStart(region) {
  const relay = createServer().listen(0, '127.0.0.1');
  await once(relay, 'listening');
  const contact = once(relay, 'connection');
  const controller = new AbortController();
  const Nodes = [{ ...region.Nodes[0], DERPPort: relay.address().port }];
  const start = aborts('start during relay setup', () =>
    Server.start({ region: JSON.stringify({ ...region, Nodes }), udp: 'disabled', signal: controller.signal }));
  const [socket] = await Promise.race([contact, start]);
  const released = new Promise((resolve) => socket.on('error', () => {}).on('close', resolve).resume());
  controller.abort(new Error(marker));
  await start;
  await released;
  relay.close();
}

async function checkEndpoints(region) {
  const text = JSON.stringify(region);
  // Compact invitations omit labels and STUN-only nodes, which grant no relay access.
  const trusted = JSON.stringify({
    ...region,
    RegionName: 'renamed',
    Nodes: [
      ...region.Nodes.map((node) => ({ ...node, Name: 'renamed' })),
      { ...region.Nodes[0], Name: 'STUN', STUNOnly: true },
    ],
  });
  const [owner, guest, stranger] = [identity(), identity(), identity()];

  note('start: options are own properties, read once');
  const options = { identity: owner, region: text, udp: 'auto' };
  let starting;
  Object.prototype.admission = 'any';
  try {
    starting = Server.start(options);
  } finally {
    delete Object.prototype.admission;
  }
  Object.assign(options, { identity: guest, region: '{}', admission: 'any' });
  const server = await starting;
  server.publicKey.fill(1);
  assert(server.publicKey.equals(owner.publicKey), 'server does not use the supplied identity');
  const invitation = hide(server.address());
  assert(validateInvitation(invitation).equals(owner.publicKey), 'invitation names another server');

  const connect = (peer, more) => Client.connect(invitation, { identity: peer, region: trusted, udp: 'disabled', ...more });
  // Any network failure would settle the call with another code before the abort.
  const denied = async (name) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error(marker)), 2000);
    await aborts(name, () => connect(stranger, { signal: controller.signal }));
    clearTimeout(timer);
  };

  note('admission: only registered identities connect');
  const key = guest.publicKey;
  const allowed = server.allow(key);
  key.fill(1);
  await allowed;
  const client = await connect(guest);
  assert(client.publicKey.equals(guest.publicKey), 'client does not use the supplied identity');
  await denied('unregistered identity');
  // The same identity connects once it is allowed, so admission caused the denial.
  await server.allow(stranger.publicKey);
  await (await connect(stranger)).close();

  note('cancellation: an abort wins until the result is delivered');
  await aborts('late abort of a start', () => Server.start({ region: text, udp: 'disabled', signal: lateAbort() }));
  await aborts('late abort of a connect', () => connect(stranger, { signal: lateAbort() }));

  note('admission: overlapping changes keep their order');
  await Promise.all([server.allow(stranger.publicKey), server.revoke(stranger.publicKey)]);
  await denied('revoked identity');
  await Promise.all([server.revoke(stranger.publicKey), server.allow(stranger.publicKey)]);
  await (await connect(stranger)).close();

  note('admission: queued changes are bounded');
  const burst = await Promise.allSettled(Array.from({ length: 33 }, async () => server.allow(guest.publicKey)));
  const excess = burst.pop();
  assert(burst.every(({ status }) => status === 'fulfilled'), 'one of 32 pending changes failed');
  assert(excess.reason?.code === 'ERR_TAILCAT_CAPACITY', 'a 33rd pending change was accepted');
  conceals('excess change', excess.reason);
  await server.allow(guest.publicKey);

  note('arguments: invalid values are rejected');
  for (const [name, value] of Object.entries(invalidKeys)) {
    await rejects(`allow ${name}`, 'ERR_TAILCAT_INVALID_KEY', () => server.allow(value));
    await rejects(`revoke ${name}`, 'ERR_TAILCAT_INVALID_KEY', () => server.revoke(value));
  }
  for (const value of invalidTimeouts) {
    await rejects(`server drain ${value}`, 'ERR_TAILCAT_INVALID_TIMEOUT', () => server.drain(value));
    await rejects(`client drain ${value}`, 'ERR_TAILCAT_INVALID_TIMEOUT', () => client.drain(value));
  }
  for (const value of invalidPorts) {
    await rejects(`listen ${value}`, 'ERR_TAILCAT_INVALID_PORT', () => server.listen(value));
  }
  await Promise.all([server.drain(2 ** 31 - 1), client.drain(5000)]);

  note('listeners: ports are assigned, exclusive and reusable');
  const first = await server.listen(0);
  const { port } = first;
  assert(Number.isInteger(port) && port > 0 && port < 65536, 'no port was assigned');
  await rejects('occupied port', 'ERR_TAILCAT_PORT_IN_USE', () => server.listen(port));
  const other = await server.listen(0);
  assert(other.port !== port, 'an occupied port was assigned');
  await Promise.all([first.close(), first.close(), other.close()]);
  const listener = await server.listen(port);
  assert(listener.port === port, 'the released port was not reused');

  note('admission: any identity connects only when requested');
  const open = await Server.start({ region: text, admission: 'any' });
  const visitor = await Client.connect(hide(open.address()), { region: text });
  await Promise.all([open.networkChanged(), visitor.networkChanged()]);
  await Promise.all([open.close(), visitor.close()]);

  note('close: concurrent work settles and later calls fail');
  Object.entries({ server, client, listener }).forEach(([name, handle]) => conceals(name, handle));
  const pending = Promise.allSettled([server.listen(0), server.revoke(guest.publicKey), server.drain(60_000), client.drain(60_000)]);
  await Promise.all([server, client, listener].map((handle) => {
    const closed = handle.close();
    assert(handle.close() === closed, 'overlapping closes do not share their completion');
    return closed;
  }));
  for (const { status, reason } of await pending) {
    assert(status === 'fulfilled' || reason.code === 'ERR_TAILCAT_CLOSED', 'close failed a pending call with the wrong code');
  }
  await Promise.all([server.close(), client.close(), listener.close()]);
  for (const [name, operation] of Object.entries({
    address: () => server.address(),
    listen: () => server.listen(0),
    allow: () => server.allow(guest.publicKey),
    revoke: () => server.revoke(guest.publicKey),
    'server drain': () => server.drain(1000),
    'client drain': () => client.drain(1000),
    'server network change': () => server.networkChanged(),
    'client network change': () => client.networkChanged(),
  })) {
    await rejects(`${name} after close`, 'ERR_TAILCAT_CLOSED', operation);
  }
}

try {
  const [region, unapproved] = readFileSync(0, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
  note('trust: invalid calls make no contact');
  await checkRejectedBeforeContact(unapproved);
  note('cancellation: an aborted start releases its relay');
  await checkAbortedStart(region);
  await checkEndpoints(region);
  // Exiting is left to the runtime: a leaked native handle must miss Go's deadline.
  console.log('{"ok":true}');
} catch (error) {
  // An unexpected message could quote a credential. Assertions here use fixed text.
  const reason = error instanceof assert.AssertionError ? error.message : `unexpected ${error?.code ?? error?.name}`;
  note(`failed: ${reason} (line ${/endpoints\.mjs:(\d+)/.exec(error?.stack)?.[1]})`);
  process.exit(1);
}

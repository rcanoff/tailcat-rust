import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { inspect } from 'node:util';
import { Identity, validateInvitation } from 'tailcat-napi';

// Assertions carry fixed messages so that a failure never prints key bytes.
const secret = Buffer.alloc(32, 0x40);
const publicKey = Buffer.from('d7b5e81d336e578b13b8d706e82d061e3038c96bce66cdcf50d566b96ddbba10', 'hex');
const fixtures = JSON.parse(readFileSync(new URL('../../interop/fixtures/addresses.json', import.meta.url), 'utf8'));

function conceals(name, value, bytes) {
  const text = inspect(value, { showHidden: true, depth: null }) + JSON.stringify(value);
  const views = [bytes.toString(), bytes.toString('hex'), bytes.toString('base64'), bytes.toString('hex', 0, 4).replace(/..\B/g, '$& '), bytes.subarray(0, 4).join(', ')];
  assert(!views.some((view) => text.includes(view)), `${name}: value is disclosed`);
}

function rejects(name, code, operation, input) {
  let error;
  try {
    operation();
  } catch (caught) {
    error = caught;
  }
  assert(error instanceof Error, `${name}: expected an error`);
  assert(error.code === code, `${name}: expected ${code}`);
  if (input) conceals(name, error, input);
}

// Neither the caller's input nor any returned copy may alias the identity.
const input = Buffer.from(secret);
const identity = Identity.fromSecret(input);
input.fill(1);
identity.publicKey.fill(1);
identity.exportSecret().fill(1);
assert(identity.publicKey.equals(publicKey), 'public key changed with a caller copy');
assert(identity.exportSecret().equals(secret), 'secret changed with a caller copy');
conceals('identity', identity, secret);

const padded = new Uint8Array(40).fill(0xff).fill(0x40, 4, 36);
assert(Identity.fromSecret(padded.subarray(4, 36)).publicKey.equals(publicKey), 'view offset was ignored');

const generated = Identity.generate();
assert(Identity.fromSecret(generated.exportSecret()).publicKey.equals(generated.publicKey), 'generated identity was not restored');
assert(!generated.publicKey.equals(Identity.generate().publicKey), 'generated identities repeat');

// Overridden accessors must not hide the memory that native code would read.
class DisguisedArray extends Uint8Array {
  get buffer() { return new ArrayBuffer(32); }
  get length() { return 32; }
  get byteLength() { return 32; }
}
assert(Identity.fromSecret(new DisguisedArray(secret)).publicKey.equals(publicKey), 'subclass was not read by its contents');

const detached = new Uint8Array(32).fill(0x40);
structuredClone(detached.buffer, { transfer: [detached.buffer] });
for (const [name, bytes] of Object.entries({
  short: secret.subarray(1),
  long: Buffer.alloc(33, 0x40),
  zero: Buffer.alloc(32),
  detached,
  shared: new Uint8Array(new SharedArrayBuffer(32)).fill(0x40),
  'shared buffer': Buffer.from(new SharedArrayBuffer(32)).fill(0x40),
  clamped: new Uint8ClampedArray(32).fill(0x40),
  int8: new Int8Array(32).fill(0x40),
  uint16: new Uint16Array(32).fill(0x40),
  'data view': new DataView(new ArrayBuffer(32)),
  'array buffer': new ArrayBuffer(32),
  array: Array(32).fill(0x40),
  imitation: Object.create(Uint8Array.prototype),
  'disguised shared': new DisguisedArray(new SharedArrayBuffer(32)).fill(0x40),
  'disguised length': new DisguisedArray(33).fill(0x40),
  string: '@'.repeat(32),
  missing: undefined,
  null: null,
})) {
  rejects(name, 'ERR_TAILCAT_INVALID_KEY', () => Identity.fromSecret(bytes), secret);
}

// TypeScript's private constructor does not exist at run time.
for (const [name, args] of Object.entries({
  'constructed from a secret': [secret],
  'constructed from an imitation': [{ publicKey: () => secret, exportSecret: () => secret }],
  'constructed from an identity': [identity],
  'constructed from nothing': [],
})) {
  rejects(name, 'ERR_TAILCAT_INVALID_KEY', () => new Identity(...args), secret);
}

const policies = { 'opt-in': 'ERR_TAILCAT_PSK_REQUIRED', 'reject-hybrid': 'ERR_TAILCAT_UNSUPPORTED_HYBRID' };
for (const policy of ['classic', 'opt-in', 'reject-hybrid']) {
  assert(fixtures.some(({ Policy }) => Policy === policy), `no ${policy} fixture`);
}
for (const { Name, Go, Policy } of fixtures) {
  if (Policy === 'classic') {
    assert(validateInvitation(Go).equals(publicKey), `${Name}: wrong server key`);
  } else {
    rejects(Name, policies[Policy], () => validateInvitation(Go), Buffer.from(Go));
  }
}

const invitation = fixtures[0].Go;
for (const [name, text] of Object.entries({
  empty: '',
  truncated: invitation.slice(0, -8),
  suffixed: `${invitation}!`,
  oversized: `tc${'A'.repeat(1 << 20)}`,
  'string object': new String(invitation),
  bytes: Buffer.from(invitation),
  missing: undefined,
})) {
  rejects(name, 'ERR_TAILCAT_INVALID_ADDRESS', () => validateInvitation(text), Buffer.from(invitation));
}

assert(createRequire(import.meta.url)('tailcat-napi').Identity === Identity, 'CommonJS and ESM load different classes');

console.log(`identity: passed on ${process.versions.bun ? `Bun ${process.versions.bun}` : `Node ${process.version}`}`);

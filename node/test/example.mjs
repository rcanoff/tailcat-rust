// Runs the example from the package's README. install.mjs copies this script into
// a consumer, next to the compiled example, and TestInstalledExample in
// interop/go/node_test.go starts it there. Stdin holds the region.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { Client } from 'tailcat-napi';
import { ask, loadIdentity, serve } from './readme.mjs';

/** Go logs these lines, so they must contain fixed text only. */
const writeLine = console.error;
const note = (text) => writeLine(`# ${text}`);

// The example logs failed streams. Go rejects any stderr line that is not a note.
const logged = [];
console.error = (...values) => logged.push(values.join(' '));

/** Settles with the error of a call that must fail. */
const failure = (call) => call.then(() => assert.fail('a call did not fail'), (error) => error);

function fail(error) {
  // An unexpected message could quote a credential. Assertions here use fixed text.
  const reason = error instanceof assert.AssertionError ? error.message : `unexpected ${error?.code ?? error?.name}`;
  note(`failed: ${reason} (line ${/(?:example|readme)\.mjs:\d+/.exec(error?.stack)?.[0]})`);
  process.exit(1);
}
process.on('uncaughtException', fail);
process.on('unhandledRejection', fail);

try {
  const region = readFileSync(0, 'utf8').trim();
  // Removed together with the consumer.
  const directory = mkdtempSync(join(import.meta.dirname, 'example-'));
  const file = (name) => join(directory, `${name}.key`);
  const [owner, guest, stranger] = await Promise.all(['owner', 'guest', 'stranger'].map((name) => loadIdentity(file(name))));
  assert((await loadIdentity(file('guest'))).publicKey.equals(guest.publicKey), 'the identity was not kept');
  assert((statSync(file('guest')).mode & 0o077) === 0, 'another user can read the identity');

  note('example: starting the server');
  const stop = new AbortController();
  let serving;
  const invitation = await new Promise((resolve, reject) => {
    const share = async (text) => resolve(text);
    // The example must ignore this extra option. Otherwise the unlisted client below gets in.
    const setup = { identity: owner, region, signal: stop.signal, admission: 'any' };
    serving = serve(setup, guest.publicKey, share);
    serving.catch(reject);
  });
  const setup = (identity, ms) => ({ identity, region, signal: AbortSignal.timeout(ms) });

  note('example: the allowed client gets its answer');
  const reply = await ask(setup(guest, 20_000), invitation, owner.publicKey, 'Ada');
  assert(reply === 'Hello, Ada', 'wrong answer');

  note('example: other servers and clients are rejected');
  const wrongServer = await failure(ask(setup(guest, 20_000), invitation, stranger.publicKey, 'Ada'));
  assert(wrongServer.message === 'The invitation is for another server', 'the server key was not checked');
  const denied = await failure(ask(setup(stranger, 2_000), invitation, owner.publicKey, 'Eve'));
  assert(denied.code === 'ABORT_ERR', 'an unlisted client was not left without an answer');

  note('example: an incomplete message gets no answer');
  assert(logged.length === 0, 'a stream failed');
  const client = await Client.connect(invitation, setup(guest, 20_000));
  const stream = await client.dial(4433);
  stream.on('error', fail);
  stream.end('{"text":"Ad');
  for await (const _ of stream) assert.fail('an incomplete message was answered');
  await client.drain(5_000);
  await client.close();

  note('example: stopping the server');
  stop.abort();
  await serving;
  assert(logged.join() === 'stream failed: invalid message', 'the incomplete message was not reported once');
  // Exiting is left to the runtime: a leaked native handle must miss Go's deadline.
  console.log('{"ok":true}');
} catch (error) {
  fail(error);
}

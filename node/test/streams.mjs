// Started by TestNodeStreams in interop/go/node_test.go, which measures the data
// that crosses its private relay. Stdin holds the region.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { Duplex } from 'node:stream';
import { setImmediate as nextTurn } from 'node:timers/promises';
import { inspect } from 'node:util';
import { Client, Identity, Server, TailcatStream } from 'tailcat-napi';

const marker = 'private-marker-that-no-error-may-repeat';
const secrets = [marker];

/** Registers a credential that no error may disclose. */
function hide(value) {
  if (typeof value === 'string') secrets.push(...value.match(/.{32}/g));
  else secrets.push(value.toString('hex'), value.toString('base64'), value.join(','));
  return value;
}

/** Go logs these lines, so they must contain fixed text only. */
const note = (text) => console.error(`# ${text}`);

/** The default limit is half the native dial timeout, so an ignored abort cannot pass by expiring. */
async function within(name, operation, limit = 10_000) {
  let timer;
  const expired = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new assert.AssertionError({ message: `${name}: still pending` })), limit);
  });
  try {
    return await Promise.race([operation, expired]);
  } finally {
    clearTimeout(timer);
  }
}

function failed(name, code, error) {
  assert(error instanceof Error, `${name}: expected an error`);
  assert(error.code === code, `${name}: expected ${code}`);
  assert(code !== 'ABORT_ERR' || error.name === 'AbortError', `${name}: expected an AbortError`);
  const text = (inspect(error, { showHidden: true, depth: null }) + JSON.stringify(error)).replace(/\s/g, '');
  assert(!secrets.some((secret) => text.includes(secret)), `${name}: a credential is disclosed`);
}

async function rejects(name, code, operation) {
  const settled = (async () => { await operation(); })().then(() => undefined, (error) => error);
  failed(name, code, await within(name, settled));
}

/** Aborts once a native call has succeeded and stopped listening, but before its caller has the result. */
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

const outcomes = new WeakMap();

/** Records how a stream ends. An error without a listener would end the process. */
function watch(stream) {
  assert(stream instanceof TailcatStream && stream instanceof Duplex, 'a call did not return a TailcatStream');
  let failure;
  stream.on('error', (error) => { failure = error; });
  outcomes.set(stream, new Promise((resolve) => { stream.on('close', () => resolve(failure)); }));
  return stream;
}

/** Waits for `close` and returns the stream's error, if any. */
const outcome = (name, stream) => within(`${name}: close`, outcomes.get(stream));

async function closes(name, ...streams) {
  for (const stream of streams) assert(await outcome(name, stream) === undefined, `${name}: a stream failed`);
}

async function release(...streams) {
  for (const stream of streams) stream.destroy();
  for (const stream of streams) await outcome('release', stream);
}

const dial = async (client, port, options) => watch(await within('dial', client.dial(port, options)));
/** Unlimited: some accepts have to stay pending. */
const accept = async (listener, options) => watch(await listener.accept(options));

const pair = (client, listener) =>
  Promise.all([dial(client, listener.port), within('accept', accept(listener))]);

/** Dials with a label, which tells the server which call a stream came from. */
async function dialLabeled(client, port, label) {
  const stream = await dial(client, port);
  stream.write(label);
  return stream;
}

/** Reads the next characters and leaves the rest unread. */
async function take(stream, length) {
  let bytes;
  while ((bytes = stream.read(length)) === null) {
    assert(stream.readable, 'a stream ended early');
    await within('read', once(stream, 'readable'));
  }
  return bytes.toString();
}

/** Uses both directions. The server has then handled everything the client sent earlier. */
async function roundTrip(local, remote) {
  local.write('ping');
  assert(await take(remote, 4) === 'ping', 'a request changed');
  remote.write('pong');
  assert(await take(local, 4) === 'pong', 'a reply changed');
}

/** Waits until JavaScript itself holds unread bytes, which closing the native stream cannot reach. */
async function prefetched(stream) {
  stream.on('readable', () => {});
  while (!stream.readableLength) await within('prefetch', once(stream, 'readable'));
}

/**
 * More than the 2.2 MiB that one direction can hold unread: 64 KiB and 1 MiB
 * in each endpoint. A write of this size blocks until the peer reads.
 */
const size = 3 << 20;
/** More than a stream reads ahead. */
const unreadSize = 256 << 10;

/** Every four bytes hold their own offset, so lost, repeated and reordered data is visible. */
function pattern(seed, length = size) {
  const bytes = Buffer.alloc(length);
  for (let at = 0; at < length; at += 4) bytes.writeUInt32LE(((seed << 24) | at) >>> 0, at);
  return bytes;
}

/** Runs a call that takes a callback and returns the callback's error. */
const called = (call) => new Promise((resolve) => { call(resolve); });

async function write(stream, bytes) {
  const error = await called((done) => stream.write(bytes, done));
  if (error) throw error;
}

/** Writes in pieces that do not line up with native transfers, respects backpressure and ends. */
async function send(stream, bytes, piece) {
  for (let at = 0; at < bytes.length; at += piece) {
    if (!stream.write(bytes.subarray(at, at + piece))) await once(stream, 'drain');
  }
  const error = await called((done) => stream.end(done));
  if (error) throw error;
}

/** Reads until the peer ends. Chunks are joined last, which exposes any reuse of their memory. */
function receive(stream) {
  return within('EOF', new Promise((resolve, reject) => {
    const chunks = [];
    stream.on('data', (chunk) => chunks.push(chunk));
    stream.on('end', () => resolve(Buffer.concat(chunks)));
    stream.on('error', reject);
    stream.on('close', () => reject(new assert.AssertionError({ message: 'a stream closed before EOF' })));
  }), 40_000);
}

/**
 * Closes a pair in order. When both ends close at once, the server holds the
 * stream's slot through TIME-WAIT, and one client can hold only eight.
 */
async function hangUp(local, remote) {
  local.destroy();
  await receive(remote);
  remote.destroy();
  await closes('hang up', local, remote);
}

/** Leaves a read, a write, a write queued behind it and an end pending. */
function block(stream, bytes) {
  return [
    receive(stream).then(() => undefined, (error) => error),
    called((done) => stream.write(bytes, done)),
    called((done) => stream.write('queued', done)),
    called((done) => stream.end(done)),
  ];
}

/** Checks that every blocked call reported why its stream ended. */
async function interrupted(name, code, stream, calls) {
  for (const error of await within(name, Promise.all(calls))) failed(name, code, error);
  failed(name, code, await outcome(name, stream));
}

/** Call right after the operation that ended the streams: nothing may be readable from then on. */
function unreadable(name, ...streams) {
  for (const stream of streams) {
    assert(stream.destroyed, `${name}: a stream is still open`);
    assert(stream.read() === null, `${name}: unread data is still available`);
  }
}

/** Records anything that a consumer could still get, including a false EOF, once its stream is cut off. */
function watchLeaks(stream) {
  const leaks = [];
  for (const event of ['data', 'end']) stream.on(event, () => leaks.push(event));
  for (const event of ['error', 'close']) {
    stream.on(event, () => { if (stream.read() !== null) leaks.push(event); });
  }
  return leaks;
}

async function checkAdmission(region) {
  const server = await Server.start({ region, udp: 'disabled' });
  const invitation = hide(server.address());
  const listener = await server.listen(0);
  const [guest, neighbor] = [identity(), identity()];
  const connect = (peer, signal) => Client.connect(invitation, { identity: peer, region, udp: 'disabled', signal });

  const first = accept(listener);
  const controller = new AbortController();
  const denied = rejects('connect before admission', 'ABORT_ERR', () => connect(guest, controller.signal));
  // A peer that starts later gets through, so the server was reachable all along.
  await server.allow(neighbor.publicKey);
  const bystander = await connect(neighbor);
  controller.abort(new Error(marker));
  await denied;

  await server.allow(guest.publicKey);
  const client = await connect(guest);
  const local = await dial(client, listener.port);
  const remote = await within('accept', first);
  for (const [name, stream, key] of [['dialed', local, server.publicKey], ['accepted', remote, guest.publicKey]]) {
    assert(stream.peerKey.equals(key), `the ${name} stream names another peer`);
    stream.peerKey.fill(1);
    assert(stream.peerKey.equals(key), `a caller changed the peer of the ${name} stream`);
  }
  await roundTrip(local, remote);
  await hangUp(local, remote);
  return { server, listener, client, bystander };
}

async function checkArguments({ server, listener, client }) {
  const { port } = listener;
  const invalid = [
    -1, 1.5, 65536, NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER, null, undefined,
    // Each of these would reach the listener if it were rounded, wrapped or converted.
    port + 0.5, port + 65536, port + 2 ** 32, port - 65536, String(port), BigInt(port), [port],
  ];
  for (const value of invalid) {
    await rejects(`listen ${value}`, 'ERR_TAILCAT_INVALID_PORT', () => server.listen(value));
  }
  for (const value of [0, -0, ...invalid]) {
    await rejects(`dial ${value}`, 'ERR_TAILCAT_INVALID_PORT', () => client.dial(value));
  }
  for (const edge of [1, 65535]) {
    const service = await server.listen(edge);
    const [local, remote] = await pair(client, service);
    await roundTrip(local, remote);
    await hangUp(local, remote);
    await service.close();
  }
  await rejects('dial an unused port', 'ERR_TAILCAT_CONNECTION_REFUSED', () => client.dial(2));
  await rejects('construct a stream', 'ERR_TAILCAT_INVALID_OPTIONS', () => new TailcatStream());

  for (const [name, options] of Object.entries({
    'null options': null,
    'text options': 'signal',
    'an unknown option': { Signal: new AbortController().signal },
    'a null signal': { signal: null },
    'an imitation signal': { signal: { aborted: false } },
    'a throwing option': { get signal() { throw new Error(marker); } },
  })) {
    await rejects(`dial with ${name}`, 'ERR_TAILCAT_INVALID_OPTIONS', () => client.dial(port, options));
    await rejects(`accept with ${name}`, 'ERR_TAILCAT_INVALID_OPTIONS', () => listener.accept(options));
  }
}

async function checkTransfers({ server, listener, client }) {
  const request = pattern(53);
  const [local, remote] = await pair(client, listener);
  // A write is complete once it is copied, so its caller, or another thread, can reuse the memory.
  const reused = Buffer.from(new SharedArrayBuffer(1000)).fill(request.subarray(0, 1000));
  await write(local, '');
  await write(local, reused);
  reused.fill(0);
  let finished = false;
  const sent = send(local, request.subarray(1000), 100_003).then(() => { finished = true; });

  // Both writes exceed what the transport holds. They finish only if each
  // stream keeps reading while its own write is blocked.
  const [busy, peer] = await pair(client, listener);
  const [up, down] = [pattern(97), pattern(167)];
  const received = Promise.all([receive(peer), receive(busy)]);
  await Promise.all([send(busy, up, up.length), send(peer, down, 65_537)]);
  const [gotUp, gotDown] = await received;
  assert(gotUp.equals(up), 'simultaneous request: wrong contents');
  assert(gotDown.equals(down), 'simultaneous reply: wrong contents');
  await closes('simultaneous transfer', busy, peer);

  // The other stream was not read during that transfer.
  assert(!finished, 'an unread stream did not hold back its writer');
  assert(remote.readableLength === 0, 'data was read without demand');
  await rejects('client drain with a blocked write', 'ERR_TAILCAT_TIMED_OUT', () => client.drain(50));
  await rejects('server drain with an open reply', 'ERR_TAILCAT_TIMED_OUT', () => server.drain(50));
  const [got] = await Promise.all([receive(remote), sent]);
  assert(got.equals(request), 'paused request: wrong contents');

  // The request has ended. Its reply starts only after another full exchange.
  const [near, far] = await pair(client, listener);
  await roundTrip(near, far);
  await hangUp(near, far);
  const reply = pattern(29, 100_000);
  const [answer] = await Promise.all([receive(local), send(remote, reply, 9_999)]);
  assert(answer.equals(reply), 'reply after EOF: wrong contents');
  await closes('reply after EOF', local, remote);
}

/** More streams than an endpoint can hold at once, so each must release its slot without a collection. */
async function checkSequence({ listener, client }) {
  for (let index = 0; index < 40; index++) {
    const [local, remote] = await pair(client, listener);
    const bytes = pattern(index, 4096);
    const [request] = await Promise.all([receive(remote), send(local, bytes, 1111)]);
    assert(request.equals(bytes), 'sequential request: wrong contents');
    // Every other client leaves without reading its reply.
    const abandoned = index % 2 === 1;
    if (abandoned) local.destroy();
    const reply = abandoned ? undefined : receive(local);
    await send(remote, bytes, 4096);
    if (reply) assert((await reply).equals(bytes), 'sequential reply: wrong contents');
    await closes('sequential stream', local, remote);
  }
}

async function checkDestroy({ listener, client }) {
  const bytes = pattern(71);
  const [local, remote] = await pair(client, listener);
  remote.write(bytes.subarray(0, unreadSize));
  await prefetched(local);
  const leaks = watchLeaks(local);
  const writes = [bytes, 'queued'].map((chunk) => called((done) => local.write(chunk, done)));
  local.destroy();
  unreadable('destroy', local);
  await closes('destroy', local);
  assert(leaks.length === 0, 'destroy delivered unread data');
  for (const error of await within('writes after destroy', Promise.all(writes))) {
    assert(error instanceof Error, 'destroy reported an unfinished write as complete');
  }
  // The peer reaches EOF, so the connection did not wait for a collection.
  const received = await receive(remote);
  assert(received.length < bytes.length, 'a blocked write finished after destroy');
  assert(received.equals(bytes.subarray(0, received.length)), 'destroy corrupted earlier writes');
  await release(remote);
}

async function checkListenerClose({ server, client }) {
  const listener = await server.listen(0);
  const { port } = listener;
  const [local, remote] = await pair(client, listener);
  const queued = await dial(client, port);
  await roundTrip(local, remote);
  // This call can already hold the queued stream when the listener closes.
  const waiting = rejects('accept while closing', 'ERR_TAILCAT_CLOSED', () => listener.accept());
  await within('listener close', listener.close());
  await waiting;
  assert((await receive(queued)).length === 0, 'an undelivered stream carried data');
  await rejects('accept after close', 'ERR_TAILCAT_CLOSED', () => listener.accept());
  await rejects('dial a closed port', 'ERR_TAILCAT_CONNECTION_REFUSED', () => client.dial(port));
  await roundTrip(local, remote);
  await release(queued);
  await hangUp(local, remote);
}

async function checkCancellation({ listener, client }) {
  const { port } = listener;
  const signal = AbortSignal.abort(new Error(marker));
  await rejects('dial after an abort', 'ABORT_ERR', () => client.dial(port, { signal }));
  await rejects('accept after an abort', 'ABORT_ERR', () => listener.accept({ signal }));

  const controller = new AbortController();
  const waiting = rejects('accept', 'ABORT_ERR', () => listener.accept({ signal: controller.signal }));
  await rejects('second accept', 'ERR_TAILCAT_CAPACITY', () => listener.accept());
  controller.abort(new Error(marker));
  await waiting;

  // None of those calls may take this stream. Its signal covers setup only.
  const setup = new AbortController();
  const [local, remote] = await Promise.all([
    dial(client, port, { signal: setup.signal }),
    within('accept', accept(listener, { signal: setup.signal })),
  ]);
  setup.abort(new Error(marker));
  await roundTrip(local, remote);

  note('cancellation: an abort wins until a stream is delivered');
  await rejects('late abort of a dial', 'ABORT_ERR', () => client.dial(port, { signal: lateAbort() }));
  const orphan = await within('accept', accept(listener));
  assert((await receive(orphan)).length === 0, 'an aborted dial sent data');
  await release(orphan);
  const lost = await dial(client, port);
  await rejects('late abort of an accept', 'ABORT_ERR', () => listener.accept({ signal: lateAbort() }));
  assert((await receive(lost)).length === 0, 'an aborted accept sent data');
  await release(lost);

  note('cancellation: an abort can race a queued stream');
  for (let turns = 0; turns < 4; turns++) {
    const raced = await dialLabeled(client, port, 'raced');
    await roundTrip(local, remote);
    const race = new AbortController();
    const call = accept(listener, { signal: race.signal })
      .catch((error) => failed('raced accept', 'ABORT_ERR', error));
    for (let turn = 0; turn < turns; turn++) await nextTurn();
    race.abort(new Error(marker));
    const kept = await within('raced accept', call);
    assert(turns > 0 || !kept, 'an earlier abort did not win');

    const fresh = await dialLabeled(client, port, 'fresh');
    let next = kept ?? await within('accept', accept(listener));
    let label = await take(next, 5);
    if (label === 'raced') {
      await hangUp(raced, next);
      next = await within('accept', accept(listener));
      label = await take(next, 5);
    } else {
      // The aborted call had already claimed the stream, so it must have closed it.
      assert((await receive(raced)).length === 0, 'a discarded stream carried data');
      await release(raced);
    }
    assert(label === 'fresh', 'an aborted accept took a later stream');
    await hangUp(fresh, next);
  }
  await hangUp(local, remote);
}

async function checkRevocation({ server, listener, client, bystander }) {
  const { port } = listener;
  const key = client.publicKey;
  const denied = 'ERR_TAILCAT_PERMISSION_DENIED';
  const bytes = pattern(113);
  const [nearby, witness] = await pair(bystander, listener);
  assert(witness.peerKey.equals(bystander.publicKey), 'a stream names another client');

  const [unreadSource, unread] = await pair(client, listener);
  const [iteratedSource, iterated] = await pair(client, listener);
  const [blockedSource, blocked] = await pair(client, listener);
  const [local, remote] = await pair(client, listener);
  // Queued on the server, never accepted.
  const stale = await dialLabeled(client, port, 'stale');
  await roundTrip(local, remote);

  unreadSource.write(bytes.subarray(0, unreadSize));
  await prefetched(unread);
  assert(unread.readableLength < unread.readableHighWaterMark + 65536, 'a stream reads ahead without a limit');
  const leaks = watchLeaks(unread);
  iteratedSource.write(bytes.subarray(0, unreadSize));
  const iterator = iterated[Symbol.asyncIterator]();
  await within('iterate', iterator.next());
  await prefetched(iterated);
  const calls = block(blocked, bytes);
  // Changing a returned key must not hide the stream from revocation.
  unread.peerKey.fill(1);

  note('revocation: unread, blocked and queued data is discarded');
  await within('revoke', server.revoke(key));
  unreadable('revoke', unread, iterated, blocked, remote);
  await rejects('iterate after revocation', denied, () => iterator.next());
  await interrupted('revoke', denied, blocked, calls);
  for (const stream of [unread, iterated, remote]) failed('revoke', denied, await outcome('revoke', stream));
  unread.removeAllListeners('readable');
  unread.resume();
  await nextTurn();
  assert(leaks.length === 0, 'revocation delivered unread data');
  await roundTrip(nearby, witness);

  note('revocation: denied dials stay pending until they are aborted');
  const waiting = accept(listener);
  const controller = new AbortController();
  // One more than an endpoint can hold.
  const dials = Array.from({ length: 33 }, async () => client.dial(port, { signal: controller.signal }));
  const codes = Promise.all(dials.map((call) => call.then(() => 'connected', (error) => error.code)));
  await rejects('excess dial', 'ERR_TAILCAT_CAPACITY', () => Promise.race(dials));
  controller.abort(new Error(marker));
  const reported = new Set(await within('aborted dials', codes));
  assert(reported.delete('ERR_TAILCAT_CAPACITY') && reported.delete('ABORT_ERR') && !reported.size,
    'a denied dial ended without an abort');

  note('revocation: a new admission revives nothing');
  await server.allow(key);
  const fresh = await dialLabeled(client, port, 'fresh');
  const admitted = await within('accept after admission', waiting);
  assert(await take(admitted, 5) === 'fresh', 'a revoked or aborted stream was accepted');
  assert(admitted.peerKey.equals(key), 'a new stream names another client');
  unreadable('new admission', unread, iterated, blocked, remote);
  // The server no longer knows this connection and resets it.
  local.resume();
  local.write('late');
  failed('revoked connection', 'ERR_TAILCAT_IO', await outcome('revoked connection', local));

  note('revocation: an accept can race a queued stream');
  const raced = await dialLabeled(client, port, 'stale');
  await roundTrip(fresh, admitted);
  const racing = accept(listener);
  await within('overlapping changes', Promise.all([server.revoke(key), server.allow(key)]));
  unreadable('overlapping changes', admitted);
  const last = await dialLabeled(client, port, 'fresh');
  let next = await within('accept during revocation', racing);
  if (next.destroyed) {
    // It was delivered before the revocation, which then ended it.
    unreadable('raced accept', next);
    next = await within('accept', accept(listener));
  }
  assert(await take(next, 5) === 'fresh', 'a revoked stream was accepted after a new admission');
  await roundTrip(nearby, witness);
  await release(unreadSource, iteratedSource, blockedSource, local, stale, fresh, raced);
  await hangUp(last, next);
  await hangUp(nearby, witness);
}

/**
 * Closes an endpoint under its streams. Like `destroy()`, that is deliberate, so
 * no stream reports an error. None may pass the cut off as EOF either.
 */
async function closeUnder(name, endpoint, { blocked, unread, awaited, idle }, bytes) {
  const calls = block(blocked, bytes);
  const leaks = watchLeaks(unread);
  const iterator = awaited[Symbol.asyncIterator]();
  const next = rejects(`${name}: iterate`, 'ERR_STREAM_PREMATURE_CLOSE', () => iterator.next());
  await within(name, endpoint.close());
  unreadable(name, blocked, unread, awaited, idle);
  await closes(name, blocked, unread, awaited);
  const [reading, writing, ...queued] = await within(name, Promise.all(calls));
  assert(reading instanceof Error, `${name}: a blocked read ended as EOF`);
  failed(`${name}: blocked write`, 'ERR_TAILCAT_CLOSED', writing);
  for (const error of queued) {
    // The runtime may fail calls that it never started with its own code.
    const code = error?.code === 'ERR_STREAM_DESTROYED' ? error.code : 'ERR_TAILCAT_CLOSED';
    failed(`${name}: queued write or end`, code, error);
  }
  await next;
  assert(leaks.length === 0, `${name}: unread data was delivered`);
  assert(idle.errored === null, `${name}: an idle stream failed`);
}

async function shutdownStreams(client, listener, bytes) {
  const [near, far] = [{}, {}];
  for (const use of ['blocked', 'unread', 'awaited']) [near[use], far[use]] = await pair(client, listener);
  // Nothing listens to these two, so an error event would end the process.
  [near.idle, far.idle] = await within('idle pair', Promise.all([client.dial(listener.port), listener.accept()]));
  for (const { unread } of [near, far]) unread.write(bytes.subarray(0, unreadSize));
  for (const { unread } of [near, far]) await prefetched(unread);
  return [near, far];
}

async function checkShutdown({ server, listener, client, bystander }) {
  const { port } = listener;
  const closed = 'ERR_TAILCAT_CLOSED';
  const bytes = pattern(211);
  // Closing either endpoint can now reset its peer. Test local cancellation
  // on independent pairs, with the opposite endpoint still running each time.
  const [near, serverPeers] = await shutdownStreams(client, listener, bytes);
  const [clientPeers, far] = await shutdownStreams(bystander, listener, bytes);
  const dialing = rejects('dial while the client closes', closed, () => client.dial(port));
  await closeUnder('client close', client, near, bytes);
  await dialing;
  await rejects('dial after the client closed', closed, () => client.dial(port));
  for (const stream of Object.values(serverPeers)) stream.destroy();

  // The racing dial above cannot satisfy an accept on a different port.
  const pending = await server.listen(0);
  const waiting = rejects('accept while the server closes', closed, () => pending.accept());
  await closeUnder('server close', server, far, bytes);
  await waiting;
  await rejects('accept after the server closed', closed, () => pending.accept());
  for (const stream of Object.values(clientPeers)) stream.destroy();
  await within('remaining handles', Promise.all([listener.close(), pending.close(), bystander.close()]));
}

function fail(error) {
  // An unexpected message could quote a credential. Assertions here use fixed text.
  const reason = error instanceof assert.AssertionError ? error.message : `unexpected ${error?.code ?? error?.name}`;
  note(`failed: ${reason} (line ${/streams\.mjs:(\d+)/.exec(error?.stack)?.[1]})`);
  process.exit(1);
}
process.on('uncaughtException', fail);
process.on('unhandledRejection', fail);

try {
  note('admission: denied by default, then allowed');
  const endpoints = await checkAdmission(readFileSync(0, 'utf8').trim());
  for (const [name, check] of Object.entries({
    'arguments: invalid ports and options are rejected': checkArguments,
    'transfers: simultaneous, paused and after EOF': checkTransfers,
    'sequence: 40 streams reuse their slots': checkSequence,
    'destroy: unread data and pending writes are discarded': checkDestroy,
    'listener: close keeps accepted streams': checkListenerClose,
    'cancellation: aborted calls take no streams': checkCancellation,
    'revocation: streams with unread and queued data': checkRevocation,
    'shutdown: blocked calls settle': checkShutdown,
  })) {
    note(name);
    await check(endpoints);
  }
  // Exiting is left to the runtime: a leaked native handle must miss Go's deadline.
  console.log('{"ok":true}');
} catch (error) {
  fail(error);
}

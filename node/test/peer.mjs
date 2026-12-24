// Started by the tests and benchmark in interop/go/node_test.go, opposite a
// Go peer that runs the same exchange. Stdin holds a role, a region
// and, except for a server, an invitation, one per line. A server's stdin stays
// open until its client has verified the reply and EOF, then ends with the line
// "verified". Stdout carries only the server's invitation, the benchmark sample
// and the final result. Stderr gets one "# STAGE MS" line for each completed
// stage, counted from startup.
import { finished } from 'node:stream/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { Client, Server } from 'tailcat-napi';

const maxInput = 128 << 10;
const confirmation = 'verified\n';
const port = 1234;
const drainMs = 5_000;
/** The bytes sent in each direction. */
const size = 2 << 20;
const request = pattern(53);
const reply = pattern(167);

const started = performance.now();
/** The stage that is running, or that ran last. */
let current = 'start';

/** Go logs these lines, so they must contain fixed text only. */
const note = (text) => console.error(`# ${text}`);
const clock = () => Math.round(performance.now() - started);

/**
 * Waits for the operation that completes a stage, then reports the stage. A
 * `quiet` stage is named only if it fails, so its report is not benchmarked.
 */
async function stage(name, operation, quiet = false) {
  current = name;
  const result = await operation;
  if (!quiet) note(`${name} ${clock()}`);
  return result;
}

/** Every four bytes hold their own offset, so lost, repeated and reordered data is visible. */
function pattern(seed) {
  const bytes = Buffer.alloc(size);
  for (let at = 0; at < size; at += 4) bytes.writeUInt32LE(((seed << 24) | at) >>> 0, at);
  return bytes;
}

/** One iterator for all reads, because leaving a `for await` loop would destroy stdin. */
const stdin = process.stdin[Symbol.asyncIterator]();

/** Returns the text up to EOF, or what has arrived once it matches `complete`. */
async function readText(limit, complete) {
  const chunks = [];
  let length = 0;
  for (;;) {
    const { done, value } = await stdin.next();
    if (done) return Buffer.concat(chunks, length).toString();
    length += value.length;
    if (length > limit) stop('the input is too long');
    chunks.push(value);
    if (complete && value.includes(10)) {
      const text = Buffer.concat(chunks, length).toString();
      if (complete.test(text)) return text;
    }
  }
}

async function readInput() {
  // Only a server's input continues later. Anything that already follows its region is an error.
  const [role, ...fields] = (await readText(maxInput, /^server\n[^\n]*\n/)).split('\n');
  if (fields.pop() !== '') stop('the input does not end with a newline');
  if (fields.length !== { server: 1, client: 2, bench: 2 }[role]) stop('unexpected input');
  return [role, ...fields];
}

/** Requires the exact confirmation and EOF. Go sends them once the client has verified the reply. */
async function readConfirmation() {
  const text = await readText(confirmation.length);
  if (text !== confirmation) stop(text ? 'unexpected confirmation' : 'the confirmation is missing');
}

/** Ends only this side of the stream. Returns once the endpoint has taken the data, before the peer has it. */
async function send(stream, bytes) {
  stream.end(bytes);
  await finished(stream, { readable: false });
}

/** Checks each chunk as it arrives, so a peer that sends too much is not buffered. Returns after EOF. */
async function receive(stream, expected) {
  let at = 0;
  // By default, iterating to EOF also destroys the side that still has to reply.
  for await (const chunk of stream.iterator({ destroyOnReturn: false })) {
    const end = at + chunk.length;
    if (end > size) stop('the peer sent too much data');
    if (!expected.subarray(at, end).equals(chunk)) stop('the peer sent wrong contents');
    at = end;
  }
  if (at !== size) stop('the peer ended its stream early');
}

async function elapsed(operation) {
  const start = performance.now();
  await operation();
  return performance.now() - start;
}

/** The CPU time that this process uses while its stream is open but idle. */
async function measureIdle() {
  // Leaves out work that is left over from startup and the dial.
  await sleep(250);
  const before = process.cpuUsage();
  const idleMs = await elapsed(() => sleep(1_000));
  const { user, system } = process.cpuUsage(before);
  return { idleMs, cpuMs: (user + system) / 1_000 };
}

async function serve(region) {
  const server = await stage('registered', Server.start({ region, udp: 'disabled', admission: 'any' }));
  const listener = await stage('listening', server.listen(port));
  console.log(server.address());
  const stream = await stage('accepted', listener.accept());
  stream.on('error', fail);
  await stage('request-received', receive(stream, request));
  await stage('reply-sent', send(stream, reply));
  await stage('finished', finished(stream));
  await stage('listener-closed', listener.close());
  // Don't spend the drain budget while the client is still receiving a slow reply.
  await stage('reply-confirmed', readConfirmation());
  await stage('drained', server.drain(drainMs));
  await stage('closed', server.close());
}

/** Returns a resource sample if `measured`. */
async function connect(region, invitation, measured) {
  const client = await stage('connected', Client.connect(invitation, { region, udp: 'disabled' }));
  const stream = await stage('dialed', client.dial(port));
  // Also covers the idle period, when no call is waiting for the stream.
  stream.on('error', fail);
  const idle = measured && await stage('idle', measureIdle());
  const transferMs = await elapsed(async () => {
    await stage('request-sent', send(stream, request), measured);
    await stage('reply-received', receive(stream, reply), measured);
  });
  await stage('finished', finished(stream));
  await stage('drained', client.drain(drainMs));
  const rssBytes = process.memoryUsage.rss();
  const closeMs = await stage('closed', elapsed(() => client.close()));
  const { bun, node } = process.versions;
  return measured && {
    runtime: bun ? 'Bun' : 'Node',
    version: bun ?? node,
    bytes: size,
    ...idle,
    rssBytes,
    transferMs,
    closeMs,
  };
}

function stop(reason) {
  note(`failed before ${current} ${clock()}: ${reason}`);
  process.exit(1);
}

function fail(error) {
  // Never print a thrown message, stack or arbitrary error name.
  const code = error?.code;
  const known = code === 'ERR_STREAM_PREMATURE_CLOSE'
    || (typeof code === 'string' && /^ERR_TAILCAT_[A-Z_]{1,32}$/.test(code));
  stop(known ? code : 'unexpected error');
}
process.on('uncaughtException', fail);
process.on('unhandledRejection', fail);

try {
  const [role, region, invitation] = await stage('start', readInput());
  if (role === 'server') {
    await serve(region);
  } else {
    const sample = await connect(region, invitation, role === 'bench');
    if (sample) console.log(JSON.stringify(sample));
  }
  // Exiting is left to the runtime: a leaked native handle must miss Go's deadline.
  console.log('{"ok":true}');
} catch (error) {
  fail(error);
}

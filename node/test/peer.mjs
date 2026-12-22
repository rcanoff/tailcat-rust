// Started by TestNodeInterop and BenchmarkNodeRelay in interop/go/node_test.go,
// opposite a Go peer that runs the same exchange. Stdin holds a role, a region
// and, except for a server, an invitation, one per line. Stdout carries only
// the server's invitation, the benchmark sample and the final result.
import assert from 'node:assert/strict';
import { finished } from 'node:stream/promises';
import { setTimeout as sleep } from 'node:timers/promises';
import { Client, Server } from 'tailcat-napi';

const maxInput = 128 << 10;
const port = 1234;
const drainMs = 5_000;
/** The bytes sent in each direction. */
const size = 2 << 20;
const request = pattern(53);
const reply = pattern(167);

/** Go logs these lines, so they must contain fixed text only. */
const note = (text) => console.error(`# ${text}`);

/** Every four bytes hold their own offset, so lost, repeated and reordered data is visible. */
function pattern(seed) {
  const bytes = Buffer.alloc(size);
  for (let at = 0; at < size; at += 4) bytes.writeUInt32LE(((seed << 24) | at) >>> 0, at);
  return bytes;
}

async function readInput() {
  const chunks = [];
  let length = 0;
  for await (const chunk of process.stdin) {
    length += chunk.length;
    assert(length <= maxInput, 'the input is too long');
    chunks.push(chunk);
  }
  const [role, ...fields] = Buffer.concat(chunks).toString().split('\n');
  assert(fields.pop() === '', 'the input does not end with a newline');
  assert(fields.length === { server: 1, client: 2, bench: 2 }[role], 'unexpected input');
  return [role, ...fields];
}

/** Sends everything and ends only this side of the stream. */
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
    assert(end <= size, 'the peer sent too much data');
    assert(expected.subarray(at, end).equals(chunk), 'the peer sent wrong contents');
    at = end;
  }
  assert(at === size, 'the peer ended its stream early');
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
  const server = await Server.start({ region, udp: 'disabled', admission: 'any' });
  const listener = await server.listen(port);
  console.log(server.address());
  note('server: waiting for a stream');
  const stream = await listener.accept();
  stream.on('error', fail);
  note('server: exchanging data');
  await receive(stream, request);
  await send(stream, reply);
  await finished(stream);
  note('server: closing');
  await listener.close();
  await server.drain(drainMs);
  await server.close();
}

/** Returns a resource sample if `measured`. */
async function connect(region, invitation, measured) {
  note('client: connecting');
  const client = await Client.connect(invitation, { region, udp: 'disabled' });
  const stream = await client.dial(port);
  // Also covers the idle period, when no call is waiting for the stream.
  stream.on('error', fail);
  const idle = measured && await measureIdle();
  note('client: exchanging data');
  const transferMs = await elapsed(async () => {
    await send(stream, request);
    await receive(stream, reply);
  });
  await finished(stream);
  note('client: closing');
  await client.drain(drainMs);
  const rssBytes = process.memoryUsage.rss();
  const closeMs = await elapsed(() => client.close());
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

function fail(error) {
  // An unexpected message could quote a credential. Assertions here use fixed text.
  const reason = error instanceof assert.AssertionError ? error.message : `unexpected ${error?.code ?? error?.name}`;
  note(`failed: ${reason} (line ${/peer\.mjs:(\d+)/.exec(error?.stack)?.[1]})`);
  process.exit(1);
}
process.on('uncaughtException', fail);
process.on('unhandledRejection', fail);

try {
  const [role, region, invitation] = await readInput();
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

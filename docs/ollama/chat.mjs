import { readFile, writeFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import { addAbortSignal } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { Identity, Server } from 'tailcat-napi';

const model = 'smollm2:135m';
const [, , folder, phoneKey] = process.argv;
const phone = Buffer.from(phoneKey, 'base64');
if (phone.length !== 32 || phone.toString('base64') !== phoneKey) {
  throw new Error('Expected the public key shown on the iPhone');
}

// One local generation at a time. Never forward a client URL, model or options.
let busy = false;
async function chat(req, res) {
  res.setHeader('Connection', 'close');
  if (req.method !== 'POST' || req.url !== '/chat') return res.writeHead(404).end();
  if (busy) return res.writeHead(429).end();
  const size = Number(req.headers['content-length']);
  if (!Number.isInteger(size)) return res.writeHead(411).end();
  if (size > 8192) return res.writeHead(413).end();

  busy = true;
  const stop = new AbortController();
  res.once('close', () => stop.abort());
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(90_000)]);
  try {
    req.setEncoding('utf8');
    let content = '';
    for await (const part of req) content += part;
    if (!content.trim()) return res.writeHead(400).end();
    const reply = await fetch('http://127.0.0.1:11434/api/chat', {
      method: 'POST', redirect: 'error', signal,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model, messages: [{ role: 'user', content }],
        stream: true, options: { num_predict: 256 } }),
    });
    if (!reply.ok) {
      await reply.body?.cancel();
      return res.writeHead(502).end();
    }
    res.writeHead(200, { 'Content-Type': 'application/x-ndjson', 'Cache-Control': 'no-store' });
    await pipeline(reply.body, async function* (body) {
      let bytes = 0;
      for await (const chunk of body) {
        bytes += chunk.length;
        if (bytes > 512 * 1024) throw new Error('Reply too long');
        yield chunk;
      }
    }, res, { signal });
  } catch {
    if (res.headersSent || res.destroyed) res.destroy();
    else res.writeHead(502).end();
  } finally {
    busy = false;
  }
}

const tls = createServer({
  key: await readFile(`${folder}/server.key`), cert: await readFile(`${folder}/server.pem`),
  ca: await readFile(`${folder}/ca.pem`), requestCert: true, rejectUnauthorized: true,
  minVersion: 'TLSv1.2', handshakeTimeout: 10_000,
}, chat);
tls.maxRequestsPerSocket = 1;
const shutdown = new AbortController();
for (const event of ['SIGINT', 'SIGTERM']) process.once(event, () => shutdown.abort());
const server = await Server.start({
  identity: Identity.generate(), signal: AbortSignal.any([shutdown.signal, AbortSignal.timeout(45_000)]),
});
try {
  await server.allow(phone);
  const listener = await server.listen(4433);
  const path = `${folder}/pairing.json`;
  await writeFile(path, JSON.stringify({
    phoneKey, invitation: server.address(), authority: await readFile(`${folder}/ca.der`, 'base64'),
    p12: await readFile(`${folder}/client.p12`, 'base64'),
  }), { mode: 0o600, flag: 'wx' });
  console.log(path);
  while (!shutdown.signal.aborted) {
    const stream = await listener.accept({ signal: shutdown.signal });
    stream.on('error', () => stream.destroy());
    addAbortSignal(AbortSignal.timeout(100_000), stream);
    // Wrap the authenticated Duplex in HTTPS. Never call tls.listen() on the Mac.
    tls.emit('connection', stream);
  }
} catch (error) {
  if (error.code !== 'ABORT_ERR') throw error;
} finally {
  await server.close();
}

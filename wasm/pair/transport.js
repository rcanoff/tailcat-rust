// One ordered stream. Frames: body length (u32), kind (u8), sequence (u32),
// filename length (u16), UTF-8 filename, bytes. All integers are big-endian.
export const limit = 16 * 1024 * 1024;
const TEXT = 1, FILE = 2, RECEIPT = 3, HEADER = 11;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export function socket(path, protocol) {
  const url = new URL(path, location.origin);
  url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  return new WebSocket(url, protocol);
}

function frame(kind, id, name, data) {
  const label = encoder.encode(name);
  if (label.length > 255 || data.length > limit) throw Error('File or name too long.');
  const bytes = new Uint8Array(HEADER + label.length + data.length);
  const v = new DataView(bytes.buffer);
  v.setUint32(0, bytes.length - 4);
  v.setUint8(4, kind);
  v.setUint32(5, id);
  v.setUint16(9, label.length);
  bytes.set(label, HEADER);
  bytes.set(data, HEADER + label.length);
  return bytes;
}

export function connect(session, server, events) {
  const ws = socket('/derp', 'derp');
  ws.binaryType = 'arraybuffer';
  let closed = false, started = false, online = false, timer;
  let rest = new Uint8Array(), sendID = 1, receiveID = 1;
  // Never splice a receipt into a partially written message.
  const queue = [];
  let incoming = new Uint8Array(HEADER), filled = 0;
  let deadline = performance.now() + 20000;
  let readDeadline = 0, sendDeadline = 0;
  function close() {
    if (closed) return;
    closed = true;
    clearInterval(timer);
    ws.close();
    session.free();
  }
  function fail(message) {
    if (closed) return;
    close();
    events.error(message);
  }
  function receive(bytes) {
    while (bytes.length) {
      const n = Math.min(incoming.length - filled, bytes.length);
      incoming.set(bytes.subarray(0, n), filled);
      filled += n;
      bytes = bytes.subarray(n);
      if (filled < incoming.length) return;
      const view = new DataView(incoming.buffer);
      const size = view.getUint32(0) + 4, kind = incoming[4], id = view.getUint32(5);
      const namesize = view.getUint16(9), length = size - HEADER - namesize;
      if (kind === RECEIPT) {
        if (!sendDeadline || id !== sendID || size !== HEADER || namesize || queue.some(item => item.data)) throw Error('receipt');
      } else if (id !== receiveID || length < 0 || length > (kind === TEXT ? 256 * 1024 : limit) ||
                 namesize > 255 || ![TEXT, FILE].includes(kind) || (kind === FILE) !== (namesize > 0)) {
        throw Error('frame');
      }
      if (size > incoming.length) {
        const body = new Uint8Array(size);
        body.set(incoming);
        incoming = body;
        readDeadline = performance.now() + 90000;
        continue;
      }
      if (kind !== RECEIPT) {
        if (queue.some(item => !item.data)) throw Error('busy');
        const name = decoder.decode(incoming.subarray(HEADER, HEADER + namesize));
        const payload = incoming.subarray(HEADER + namesize);
        if (kind === FILE && (!name || /[\x00-\x1f/\\]/.test(name))) throw Error('name');
        events.receive(kind === FILE ? {name, file: new Blob([payload])} : {text: decoder.decode(payload)});
        queue.push({bytes:frame(RECEIPT, id, '', new Uint8Array()), offset:0, data:false});
        receiveID++;
      } else {
        sendDeadline = 0;
        sendID++;
        events.delivered();
      }
      incoming = new Uint8Array(HEADER);
      filled = 0;
      readDeadline = 0;
    }
  }
  function pump() {
    const now = performance.now();
    if ((deadline && now > deadline) || (readDeadline && now > readDeadline) ||
        (sendDeadline && now > sendDeadline)) return fail('Timed out. No automatic retry was made.');
    session.tick();
    if (server && !started && session.ready()) {
      started = true;
      events.ready();
    }
    if (!online && session.connected()) {
      online = true;
      deadline = 0;
      events.connected();
    }
    if (online) {
      for (let chunk; (chunk = session.read())?.length;) receive(chunk);
      const item = queue[0];
      if (item && ws.bufferedAmount < 65536) {
        const n = session.write(item.bytes.subarray(item.offset, item.offset + 8192));
        item.offset += n;
        if (item.data && n) events.progress(Math.min(99, Math.floor(100 * item.offset / item.bytes.length)));
        if (item.offset === item.bytes.length) queue.shift();
      }
    }
    for (let packet; (packet = session.drain());) {
      if (ws.bufferedAmount + packet.length > 262144) throw Error('capacity');
      ws.send(packet);
    }
  }
  function run(fn) {
    if (closed) return;
    try { fn(); } catch { fail('The encrypted connection stopped. Pair again to reconnect.'); }
  }
  ws.onopen = () => run(() => {
    if (ws.protocol !== 'derp') throw Error('protocol');
    timer = setInterval(() => run(pump), 10);
  });
  ws.onmessage = ({data}) => run(() => {
    if (!(data instanceof ArrayBuffer) || data.byteLength + rest.length > 131146) throw Error('capacity');
    let packet = new Uint8Array(data);
    if (rest.length) {
      packet = new Uint8Array(rest.length + data.byteLength);
      packet.set(rest);
      packet.set(new Uint8Array(data), rest.length);
    }
    const view = new DataView(packet.buffer);
    let offset = 0;
    while (packet.length - offset >= 5) {
      const size = view.getUint32(offset + 1);
      if (size > 65568) throw Error('frame');
      if (packet.length - offset < 5 + size) break;
      session.frame(packet[offset], packet.subarray(offset + 5, offset + 5 + size));
      offset += size + 5;
      pump();
      if (closed) return;
    }
    rest = packet.slice(offset);
  });
  ws.onclose = () => fail('The relay disconnected. Pair again to reconnect.');
  return {close, send(data, name = '') {
    if (!online || closed || sendDeadline) throw Error('Not ready to send.');
    queue.push({bytes:frame(name ? FILE : TEXT, sendID, name, data), offset:0, data:true});
    sendDeadline = performance.now() + 90000;
  }};
}

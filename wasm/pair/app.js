import {createIdentity} from './bundle/client.js';
import {relays, endpoint, invitation} from './relays.js';
import * as QR from './qr.js';
import {connect, limit, socket} from './transport.js';

const $ = id => document.getElementById(id);
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g), v => parseInt(v, 16));
const startHash = location.hash;
history.replaceState(null, '', '/');
let server, current, invite, online, busy, pending, selected, preparing, hideProgress;
const urls = new Map();
let retained = 0;
function removeItem(item) {
  if (urls.has(item)) {
    const {url, size} = urls.get(item);
    URL.revokeObjectURL(url);
    retained -= size;
    urls.delete(item);
  }
  item.remove();
}
function clear() {
  while ($('items').lastChild) removeItem($('items').lastChild);
  $('items').scrollTop = 0;
  $('clear').hidden = true;
}
function bubble({name, file, text}, mine) {
  const item = document.createElement('article');
  if (mine) item.className = 'mine';
  const author = document.createElement('strong');
  author.textContent = mine === server ? 'Server' : 'Client';
  item.append(author);
  if (file) {
    const link = document.createElement('a');
    link.download = name;
    link.href = URL.createObjectURL(file);
    urls.set(item, {url: link.href, size: file.size});
    retained += file.size;
    const image = new Image();
    image.alt = name;
    image.onload = () => { if (item === $('items').lastChild) scrollChat(); };
    image.onerror = () => image.remove();
    image.src = link.href;
    link.append(image, `Save photo · ${sizeLabel(file.size)}`);
    item.append(link);
  } else {
    const message = document.createElement('div');
    message.textContent = text;
    item.append(message);
  }
  const meta = document.createElement('small');
  const delivery = document.createElement('span');
  meta.append(new Date().toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'}));
  if (mine) {
    delivery.textContent = 'Sending…';
    meta.append(' · ', delivery);
  }
  item.append(meta);
  const items = $('items');
  items.append(item);
  while (items.childElementCount > 80 || retained > 2 * limit) removeItem(items.firstChild);
  scrollChat();
  $('clear').hidden = false;
  return delivery;
}
function scrollChat() {
  $('items').scrollTop = $('items').scrollHeight;
}
function sizeLabel(size) {
  return size >= 1048576 ? `${(size / 1048576).toFixed(1)} MiB` : `${Math.ceil(size / 1024)} KiB`;
}
function controls() {
  const locked = !online || busy || !!preparing;
  $('text').disabled = !!selected || locked;
  $('file').disabled = $('camera').disabled = locked;
  $('clear').disabled = $('remove').disabled = busy;
  $('submit').disabled = locked || (!selected && !$('text').value.trim());
}
function show(status, title, hint, panel, kind = '') {
  $('status').textContent = status;
  $('status').dataset.kind = kind;
  $('title').textContent = title;
  $('hint').textContent = hint;
  for (const id of ['invite','join','check','reset']) $(id).hidden = panel !== id;
  $('decision').hidden = !server;
  $('region').hidden = !server && panel === 'join';
  $('relay').disabled = !server || panel !== 'invite';
  document.body.dataset.connected = String(online);
  $('pairing').hidden = online;
  $('chat').hidden = !online;
  controls();
}
function stop() {
  resetFile();
  clearTimeout(hideProgress);
  $('transfer').hidden = true;
  pending = null;
  clear();
  const previous = current;
  current = null;
  clearInterval(previous?.countdown);
  clearTimeout(previous?.timeout);
  previous?.pair?.close();
  previous?.stream?.close();
  if (previous?.identity) {
    if (previous.server) previous.identity.free();
    else previous.identity.close();
  }
  online = busy = false;
  invite = '';
}
function error(message) {
  if (pending) message += ' Delivery was not confirmed.';
  stop();
  $('reset').textContent = server ? 'Create new QR' : 'Try another link';
  show('Disconnected', 'Pair again', message, 'reset', 'error');
}
async function role(isServer, hash) {
  stop();
  server = isServer;
  $('server').setAttribute('aria-pressed', server);
  $('client').setAttribute('aria-pressed', !server);
  $('peer').textContent = server ? 'Client' : 'Server';
  $('self').textContent = server ? 'You’re Server' : 'You’re Client';
  $('send').reset();
  $('join').reset();
  $('result').textContent = '';
  $('copy').textContent = 'Copy link';
  if (!server && !hash) {
    show('Not paired','Join a server','Scan its QR with your camera, or paste its one-time link here.', 'join');
    return;
  }
  const match = hash?.match(/^#([a-f0-9]{32})\.([a-f0-9]{64})\.([a-z0-9]{1,8})$/);
  if (!server && (!match || !relays.has(match[3]))) return error('Invalid pairing link. Scan a new QR code.');
  if (!server) $('relay').value = match[3];
  const relay = $('relay').value;
  const node = relays.get(relay);
  const target = endpoint(node);
  $('self').textContent += ` · ${node.city}`;
  show('Connecting', 'Opening session', 'Keep this page open.');
  const state = current = {server, phase:'opening'};
  try {
    if (server) {
      const listener = await import('./browser_check.js');
      await listener.default();
      if (state !== current) return;
      state.identity = listener.Identity.generate();
    } else {
      const client = await createIdentity();
      if (state !== current) { client.close(); return; }
      state.identity = client;
    }
  } catch {
    if (state === current) error('Could not load the browser library. Reload to try again.');
    return;
  }
  const identity = state.identity;
  const key = hex(server ? identity.public() : identity.publicKey);
  const pair = state.pair = socket('/pair');
  function timeout(ms) {
    clearTimeout(state.timeout);
    state.timeout = setTimeout(() => { if (state === current) error('Session expired. Use a fresh code.'); }, ms);
  }
  timeout(12000);
  pair.onopen = () => {
    if (state === current) pair.send(JSON.stringify(server ? {type:'host',key,relay} : {type:'join',key,relay,room:match[1]}));
  };
  pair.onclose = () => {
    if (state === current && state.phase !== 'accepted') error('Pairing closed. Use a new code.');
  };
  function openStream(offer) {
    timeout(25000);
    show('Connecting','Securing the stream','Waiting for both browsers to connect.');
    const expected = unhex(state.peer);
    let session;
    if (server) {
      const psk = crypto.getRandomValues(new Uint8Array(32));
      try {
        offer = invitation(identity, psk, target.native);
        session = identity.listen(expected, psk);
      } finally { psk.fill(0); }
    } else {
      session = identity.open({...target, approved:target.relay, expected, offer, port:4433, timeoutMs:3600000});
      offer = undefined;
    }
    state.stream = connect(session, server, target.relay, {
      ready() {
        state.phase = 'accepted';
        pair.send(JSON.stringify({type:'accept', offer}));
        offer = undefined;
      },
      connected() {
        clearTimeout(state.timeout);
        online = true;
        $('reset').textContent = 'Disconnect';
        show('Connected', '', '', 'reset', 'on');
      },
      error,
      receive(message) { bubble(message, false); },
      progress,
      delivered() {
        busy = false;
        pending.textContent = 'Delivered';
        pending = null;
        progress(100);
        hideProgress = setTimeout(() => { $('transfer').hidden = true; }, 1200);
        controls();
      }
    });
  }
  pair.onmessage = async event => {
    if (state !== current) return;
    try {
      const msg = JSON.parse(event.data);
      if (msg.type === 'error') return error('That code expired or was already used.');
      if (msg.type === 'reject') return error('The server declined this request.');
      if (server && msg.type === 'room' && /^[a-f0-9]{32}$/.test(msg.room)) {
        invite = `${location.origin}/#${msg.room}.${key}.${relay}`;
        const expires = Date.now() + 300000;
        const countdown = () => {
          const seconds = Math.max(0, Math.ceil((expires - Date.now()) / 1000));
          $('expiry').textContent = `Single use · expires in ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2,'0')}`;
        };
        countdown();
        state.countdown = setInterval(countdown, 1000);
        timeout(300000);
        await QR.toCanvas($('qr'), invite, {width:528, margin:4, color:{dark:'#102e26'}});
        // Keep the high-resolution bitmap, but let the card size the canvas.
        $('qr').removeAttribute('style');
        if (state === current && !state.peer) show('Waiting for client','Pair a device','Scan with your phone camera, then open the link in Safari.', 'invite');
      } else if (msg.type === (server ? 'request' : 'waiting')) {
        if (!/^[a-f0-9]{64}$/.test(msg.key) || (!server && msg.key !== match[2])) throw Error('identity');
        state.peer = msg.key;
        clearInterval(state.countdown);
        invite = '';
        timeout(90000);
        const keys = server ? key + msg.key : msg.key + key;
        const digest = await crypto.subtle.digest('SHA-256', unhex(keys));
        if (state !== current || state.phase === 'accepted') return;
        const code = hex(new Uint8Array(digest)).slice(0,8).toUpperCase();
        $('code').textContent = code.slice(0,4) + ' ' + code.slice(4);
        show('Confirm pairing',server ? 'Does this code match?' : 'Waiting for approval',server ? 'Allow only if you see the same code on your other device.' : 'Compare this code with the server, then tap Allow there.', 'check');
        if (server) $('approve').onclick = () => {
          if (state !== current || state.stream) return;
          try { openStream(); } catch { error('Unable to open the listener.'); }
        };
      } else if (!server && msg.type === 'accept' && state.peer) {
        state.phase = 'accepted';
        openStream(msg.offer);
      } else throw Error('state');
    } catch { if (state === current) error('Pairing failed. Check the link and try again.'); }
  };
}
$('relay').onchange = () => role(true);
$('reject').onclick = () => {
  current.pair.send(JSON.stringify({type:'reject'}));
  error('Request declined.');
};
$('server').onclick = () => { if (!server) role(true); };
$('client').onclick = () => { if (server) role(false); };
$('reset').onclick = $('refresh').onclick = () => role(server);
$('clear').onclick = clear;
$('copy').onclick = async () => {
  try { await navigator.clipboard.writeText(invite); $('copy').textContent = 'Link copied'; }
  catch { $('copy').textContent = 'Use the QR instead'; }
};
$('join').onsubmit = event => {
  event.preventDefault();
  const url = new URL($('link').value);
  if (url.origin !== location.origin || url.pathname !== '/' || !url.hash) return error('Use a pairing link from this site.');
  role(false, url.hash);
};
function resetFile() {
  preparing = selected = null;
  const preview = $('preview');
  if (preview.src) URL.revokeObjectURL(preview.src);
  preview.removeAttribute('src');
  $('attachment').hidden = true;
  $('file').value = $('camera').value = '';
  $('filename').textContent = '';
  $('result').textContent = '';
  $('result').dataset.error = 'false';
}
function progress(value) {
  if (value === $('progress').value && !$('transfer').hidden) return;
  $('transfer').hidden = false;
  $('progress').value = value;
  $('percent').textContent = value === 99 ? '99% · Awaiting receipt' : `${value}%`;
}
function warn(message) {
  $('result').textContent = message;
  $('result').dataset.error = 'true';
}
async function compress(file) {
  const image = new Image();
  image.src = URL.createObjectURL(file);
  try {
    await image.decode();
    const scale = Math.min(1, 1600 / Math.max(image.naturalWidth, image.naturalHeight));
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(1, Math.round(image.naturalWidth * scale));
    canvas.height = Math.max(1, Math.round(image.naturalHeight * scale));
    const context = canvas.getContext('2d');
    context.fillStyle = 'white';
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.drawImage(image, 0, 0, canvas.width, canvas.height);
    const jpeg = await new Promise(resolve => canvas.toBlob(resolve, 'image/jpeg', 0.8));
    canvas.width = canvas.height = 0;
    if (!jpeg) throw Error('encode');
    if (jpeg.size >= file.size) return file;
    return new File([jpeg], 'photo.jpg', {type:'image/jpeg'});
  } finally {
    URL.revokeObjectURL(image.src);
  }
}
$('remove').onclick = () => { resetFile(); controls(); };
$('camera').onchange = $('file').onchange = async event => {
  const file = event.target.files[0];
  if (!file || !online || busy) return;
  resetFile();
  if (!/^image[/](jpeg|png|webp|heic|heif|avif)$/i.test(file.type) || file.size > 48 * 1048576) {
    warn('Choose a supported photo up to 48 MiB.');
    controls();
    return;
  }
  preparing = file;
  $('result').textContent = 'Preparing photo on this device…';
  controls();
  try {
    const photo = await compress(file);
    if (preparing !== file) return;
    if (photo.size > limit) throw Error('size');
    selected = photo;
    $('preview').src = URL.createObjectURL(photo);
    $('filename').textContent = photo.size < file.size
      ? `Photo ready\n${sizeLabel(file.size)} → ${sizeLabel(photo.size)}`
      : `Photo ready · ${sizeLabel(photo.size)}`;
    $('attachment').hidden = false;
    $('result').textContent = '';
  } catch {
    if (preparing === file) warn('Could not prepare this photo. Try a smaller JPEG or PNG.');
  } finally {
    if (preparing === file) {
      preparing = null;
      controls();
    }
  }
};
$('text').oninput = () => {
  $('result').textContent = '';
  controls();
};
$('text').onkeydown = event => {
  if (event.key === 'Enter' && !event.shiftKey && !event.isComposing) {
    event.preventDefault();
    if (!$('submit').disabled) $('send').requestSubmit();
  }
};
$('send').onsubmit = async event => {
  event.preventDefault();
  if ($('submit').disabled) return;
  const state = current, file = selected, text = $('text').value;
  busy = true;
  clearTimeout(hideProgress);
  $('transfer').hidden = true;
  controls();
  try {
    const bytes = file ? new Uint8Array(await file.arrayBuffer()) : new TextEncoder().encode(text);
    if (state !== current) return;
    state.stream.send(bytes, file?.name);
    pending = bubble(file ? {file, name:file.name} : {text}, true);
    if (!file) $('text').value = '';
    resetFile();
    progress(0);
  } catch {
    if (current !== state) return;
    busy = false;
    warn('Could not send this message. Try again.');
    controls();
  }
};
window.addEventListener('pagehide', stop);
window.addEventListener('pageshow', event => { if (event.persisted) role(server); });
try {
  for (const [id, node] of relays) $('relay').add(new Option(node.city, id));
  await role(!startHash, startHash);
} catch { error('Unable to load WebAssembly. Reload this page.'); }

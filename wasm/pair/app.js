import {relays, endpoint, invitation, fastestRelay} from './relays.js';
import {connect, limit, socket} from './transport.js';

const $ = id => document.getElementById(id);
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g), v => parseInt(v, 16));
const startHash = location.hash;
history.replaceState(null, '', '/');
let server, current, invite, online, busy, pending, selected, hideProgress;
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
  const locked = !online || busy;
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
  previous?.probes.abort();
  $('relay').options[0].text = 'Automatic';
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
let hostModules;
async function loadHost() {
  const [listener, QR, wasm] = await Promise.all([
    import('./browser_check.js'), import('./qr.js'),
    fetch(new URL('./browser_check_bg.wasm', import.meta.url))
  ]);
  await listener.default({module_or_path:wasm});
  return {listener, QR};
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
  if (!server && (!match || (match[3] !== 'auto' && !relays.has(match[3])))) return error('Invalid pairing link. Scan a new QR code.');
  if (!server) $('relay').value = match[3];
  const relay = $('relay').value;
  const automatic = relay === 'auto';
  show('Connecting', 'Opening session', 'Keep this page open.');
  const pair = socket('/pair');
  const state = current = {server, pair, phase:'opening', probes:new AbortController()};
  const opened = new Promise(resolve => {
    pair.onopen = () => resolve(true);
    pair.onclose = () => {
      resolve(false);
      if (state === current && state.phase !== 'accepted') error('Pairing closed. Use a new code.');
    };
  });
  timeout(12000);
  let QR;
  try {
    if (server) {
      const modules = await (hostModules ??= loadHost());
      QR = modules.QR;
      if (state !== current) return;
      state.identity = modules.listener.Identity.generate();
    } else {
      const {createIdentity} = await import('./bundle/client.js');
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
  function timeout(ms) {
    clearTimeout(state.timeout);
    state.timeout = setTimeout(() => { if (state === current) error('Session expired. Use a fresh code.'); }, ms);
  }
  if (!await opened || state !== current) return;
  pair.send(JSON.stringify(server ? {type:'host',key,relay} : {type:'join',key,relay,room:match[1]}));
  function openStream(id, offer) {
    if (!relays.has(id) || (!automatic && id !== relay)) throw Error('relay');
    const node = relays.get(id);
    const target = endpoint(node);
    $('self').textContent += ` · ${node.city}`;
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
        pair.send(JSON.stringify({type:'accept', offer, relay:id}));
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
        if (state !== current || state.peer) return;
        show('Waiting for client','Pair a device','Scan with your phone camera, then open the link in Safari.', 'invite');
        if (automatic) {
          $('relay').options[0].text = 'Automatic · checking…';
          state.choice = fastestRelay(state.probes.signal);
          const id = await state.choice;
          if (state !== current) return;
          $('relay').options[0].text = id ? `Auto · ${relays.get(id).city}` : 'Auto · unavailable';
          if (!id && !state.peer) $('hint').textContent = 'No relay responded. Choose a city or generate a new QR to retry.';
        }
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
        if (server) $('approve').onclick = async () => {
          if (state !== current || state.stream) return;
          if (state.phase === 'selecting') return;
          state.phase = 'selecting';
          const id = automatic ? await state.choice : relay;
          if (state !== current) return;
          if (!id) return error('No relay responded. Generate a new QR or choose a city.');
          try { openStream(id); } catch { error('Unable to open the listener.'); }
        };
      } else if (!server && msg.type === 'accept' && state.peer) {
        state.phase = 'accepted';
        openStream(automatic ? msg.relay : relay, msg.offer);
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
  selected = null;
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
$('remove').onclick = () => { resetFile(); controls(); };
$('camera').onchange = $('file').onchange = event => {
  const file = event.target.files[0];
  if (!file || !online || busy) return;
  resetFile();
  if (!/^image[/](jpeg|png|webp|heic|heif|avif)$/i.test(file.type)) {
    warn('Choose a JPEG, PNG, WebP, HEIC, HEIF or AVIF photo.');
  } else if (file.size > limit) {
    warn(`Photo too large. Choose an original up to ${limit / 1048576} MiB.`);
  } else {
    selected = file;
    $('preview').src = URL.createObjectURL(file);
    $('filename').textContent = `Original photo · ${sizeLabel(file.size)}`;
    $('attachment').hidden = false;
  }
  controls();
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

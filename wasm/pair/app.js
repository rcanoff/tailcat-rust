import init, {Identity} from './browser_check.js';
import * as QR from './qr.js';
import {connect, limit, socket} from './transport.js';

const $ = id => document.getElementById(id);
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const unhex = s => Uint8Array.from(s.match(/../g), v => parseInt(v, 16));
const startHash = location.hash;
history.replaceState(null, '', '/');
let server, current, invite, online, busy;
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
  $('empty').hidden = !server;
  $('clear').hidden = true;
}
function receive({name, file, text}) {
  const item = document.createElement('article');
  if (file) {
    const link = document.createElement('a');
    link.download = name;
    link.href = URL.createObjectURL(file);
    urls.set(item, {url: link.href, size: file.size});
    retained += file.size;
    link.textContent = `Save ${name} · ${file.size.toLocaleString()} bytes`;
    item.append(link);
  } else item.textContent = text;
  const time = document.createElement('small');
  time.textContent = 'Received · ' + new Date().toLocaleTimeString();
  item.append(time);
  $('items').prepend(item);
  while ($('items').childElementCount > 10 || retained > 2 * limit) removeItem($('items').lastChild);
  $('empty').hidden = true;
  $('clear').hidden = false;
}
function controls() {
  $('text').disabled = !online || busy || !!$('file').files.length;
  $('file').disabled = !online || busy;
  $('remove').disabled = busy;
  $('submit').disabled = !online || busy || (!$('file').files.length && !$('text').value.trim());
}
function show(status, title, hint, panel, kind = '') {
  $('status').textContent = status;
  $('status').dataset.kind = kind;
  $('title').textContent = title;
  $('hint').textContent = hint;
  for (const id of ['invite','join','check','reset']) $(id).hidden = panel !== id;
  $('decision').hidden = !server;
  document.body.dataset.connected = String(online);
  controls();
}
function stop() {
  resetFile();
  const previous = current;
  current = null;
  clearInterval(previous?.countdown);
  clearTimeout(previous?.timeout);
  previous?.pair?.close();
  previous?.stream?.close();
  previous?.identity?.free();
  online = busy = false;
  invite = '';
}
function error(message) {
  if (busy) $('result').textContent = 'Receipt not confirmed.';
  stop();
  $('reset').textContent = server ? 'Create new QR' : 'Try another link';
  show('Disconnected', 'Pair again', message, 'reset', 'error');
}
function role(isServer, hash) {
  stop();
  server = isServer;
  $('server').setAttribute('aria-pressed', server);
  $('client').setAttribute('aria-pressed', !server);
  $('feedTitle').textContent = server ? 'Inbox' : 'Send data';
  $('send').hidden = server;
  $('send').reset();
  $('join').reset();
  $('result').textContent = '';
  $('copy').textContent = 'Copy link';
  clear();
  if (!server && !hash) {
    show('Not paired','Join a server','Scan its QR with your camera, or paste its one-time link here.', 'join');
    return;
  }
  const match = hash?.match(/^#([a-f0-9]{32})\.([a-f0-9]{64})$/);
  if (!server && !match) return error('Invalid pairing link. Scan a new QR code.');
  show('Connecting', 'Opening session', 'Keep this page open.');
  const identity = Identity.generate();
  const key = hex(identity.public());
  const pair = socket('/pair');
  const state = current = {identity, pair, phase:'opening'};
  function timeout(ms) {
    clearTimeout(state.timeout);
    state.timeout = setTimeout(() => { if (state === current) error('Session expired. Use a fresh code.'); }, ms);
  }
  timeout(12000);
  pair.onopen = () => {
    if (state === current) pair.send(JSON.stringify(server ? {type:'host',key} : {type:'join',key,room:match[1]}));
  };
  pair.onclose = () => {
    if (state === current && state.phase !== 'accepted') error('Pairing closed. Use a new code.');
  };
  function openStream() {
    timeout(25000);
    show('Connecting','Securing the stream','Waiting for both browsers to connect.');
    state.stream = connect(identity.pair(unhex(state.peer), server), server, {
      ready() {
        state.phase = 'accepted';
        pair.send(JSON.stringify({type:'accept'}));
      },
      connected() {
        clearTimeout(state.timeout);
        online = true;
        $('reset').textContent = 'Disconnect';
        show('Connected',server ? 'Ready to receive' : 'Ready to send',server ? 'Only this paired browser can send. Save files before they leave the inbox (10 items or 32 MiB).' : 'Wait for a receipt before leaving this page.', 'reset','on');
      },
      error, receive,
      delivered() {
        busy = false;
        $('send').reset();
        resetFile();
        $('result').textContent = 'Received by the other browser.';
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
        invite = `${location.origin}/#${msg.room}.${key}`;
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
        openStream();
      } else throw Error('state');
    } catch { if (state === current) error('Pairing failed. Check the link and try again.'); }
  };
}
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
  const preview = $('preview');
  if (preview.src) URL.revokeObjectURL(preview.src);
  preview.removeAttribute('src');
  preview.hidden = $('attachment').hidden = true;
  $('file').value = '';
  $('filename').textContent = '';
  $('selection').dataset.error = 'false';
  $('selection').textContent = `Text or one file up to ${limit / 1048576} MiB`;
}
$('remove').onclick = () => { resetFile(); controls(); };
$('preview').onerror = () => { $('preview').hidden = true; };
$('file').onchange = () => {
  const file = $('file').files[0];
  $('result').textContent = '';
  if (!file || file.size > limit) {
    resetFile();
    if (file) {
      $('selection').dataset.error = 'true';
      $('selection').textContent = `File too large (${(file.size / 1048576).toFixed(1)} MiB). Choose a file up to ${limit / 1048576} MiB.`;
    }
  } else {
    const preview = $('preview');
    if (preview.src) URL.revokeObjectURL(preview.src);
    preview.hidden = !/^image[/](jpeg|png|webp|heic|heif|avif)$/i.test(file.type);
    if (!preview.hidden) preview.src = URL.createObjectURL(file);
    else preview.removeAttribute('src');
    $('filename').textContent = `${file.name} · ${file.size.toLocaleString()} bytes`;
    $('attachment').hidden = false;
    $('selection').dataset.error = 'false';
    $('selection').textContent = online ? 'Ready. Tap Send to transfer the original file.' : 'Disconnected. Pair again before sending.';
  }
  controls();
};
$('text').oninput = () => { $('result').textContent = ''; controls(); };
$('send').onsubmit = async event => {
  event.preventDefault();
  if (!online || busy) return;
  const state = current, file = $('file').files[0];
  busy = true;
  controls();
  $('result').textContent = 'Waiting for receipt…';
  try {
    const bytes = file ? new Uint8Array(await file.arrayBuffer()) : new TextEncoder().encode($('text').value);
    if (current === state) state.stream.send(bytes, file?.name);
  } catch {
    if (current !== state) return;
    busy = false;
    $('result').textContent = 'Could not send. Check the size and file name.';
    controls();
  }
};
window.addEventListener('pagehide', stop);
window.addEventListener('pageshow', event => { if (event.persisted) role(server); });
try {
  await init();
  role(!startHash, startHash);
} catch { error('Unable to load WebAssembly. Reload this page.'); }

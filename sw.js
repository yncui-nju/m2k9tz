/* 青禾教师版 —— 加密内容访问层
 * 全部内容文件以 AES-256-GCM 密文形式存放，密钥由访问密码经 PBKDF2-SHA256 派生，
 * 仅在浏览器内存中短暂存在，不落盘、不上传。密码错误则无法解出任何字节。
 */
'use strict';

const SALT_HEX = '6191bec564ba5d7fa7da1b0c99c0cde1';
const ITERATIONS = 310000;
const MANIFEST_NAME = "a583c187a611c6db98.b";

let cryptoKey = null;      // 解锁后驻留内存，刷新丢失即回到密码页
let index = null;          // 路径 -> {f: 密文文件名, t: MIME}
let gateTemplate = null;
const blobCache = new Map();

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
const SALT = hexToBytes(SALT_HEX);

self.addEventListener('install', () => { self.skipWaiting(); });
self.addEventListener('activate', (event) => { event.waitUntil(self.clients.claim()); });

async function deriveKey(password) {
  const base = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: SALT, iterations: ITERATIONS, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
  );
}

async function decryptBytes(buf, key) {
  const iv = buf.subarray(0, 12);
  const body = buf.subarray(12);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, body));
}

async function loadBlob(name) {
  if (blobCache.has(name)) return blobCache.get(name);
  const url = new URL('enc/' + name, self.registration.scope).href;
  const res = await fetch(url, { cache: 'default' });
  if (!res.ok) throw new Error('blob ' + res.status);
  const bytes = new Uint8Array(await res.arrayBuffer());
  blobCache.set(name, bytes);
  return bytes;
}

async function tryUnlock(password) {
  const key = await deriveKey(password);
  const plain = await decryptBytes(await loadBlob(MANIFEST_NAME), key);
  const list = JSON.parse(new TextDecoder().decode(plain));
  const next = new Map();
  for (const item of list) next.set(item.p, item);
  cryptoKey = key;
  index = next;
  return true;
}

self.addEventListener('message', (event) => {
  const data = event.data || {};
  if (data.type !== 'unlock') return;
  const port = event.ports && event.ports[0];
  const reply = (payload) => {
    if (port) port.postMessage(payload);
    else if (event.source) event.source.postMessage(payload);
  };
  event.waitUntil((async () => {
    try {
      await tryUnlock(String(data.password || ''));
      reply({ type: 'unlock-result', ok: true });
    } catch (err) {
      reply({ type: 'unlock-result', ok: false });
    }
  })());
});

async function gateResponse(requestedPath) {
  if (!gateTemplate) {
    const url = new URL('index.html', self.registration.scope).href;
    gateTemplate = await (await fetch(url, { cache: 'reload' })).text();
  }
  const html = gateTemplate.replace('__NEXT__', requestedPath.replace(/'/g, '%27'));
  return new Response(html, {
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

async function serve(request, url, scope) {
  if (request.method !== 'GET') return new Response('Method Not Allowed', { status: 405 });

  let rel = decodeURIComponent(url.pathname.slice(scope.pathname.length));
  if (rel === '' || rel.endsWith('/')) rel += 'index.html';
  rel = rel.replace(/^\/+/, '');

  const isNavigation = request.mode === 'navigate';

  if (!cryptoKey || !index) {
    if (isNavigation) return gateResponse(url.pathname);
    return new Response('需要先输入访问密码', {
      status: 401, headers: { 'Content-Type': 'text/plain; charset=utf-8' }
    });
  }

  const entry = index.get(rel);
  if (!entry) {
    if (isNavigation) return gateResponse(url.pathname);
    return new Response('Not found', { status: 404, headers: { 'Content-Type': 'text/plain' } });
  }

  const plain = await decryptBytes(await loadBlob(entry.f), cryptoKey);
  const isText = /^text\/|javascript|json|svg/.test(entry.t);
  const body = isText ? new TextDecoder().decode(plain) : plain;
  return new Response(body, {
    headers: { 'Content-Type': entry.t, 'Cache-Control': 'no-store' }
  });
}

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  const scope = new URL(self.registration.scope);
  if (url.origin !== scope.origin) return;
  if (!url.pathname.startsWith(scope.pathname)) return;
  event.respondWith(serve(event.request, url, scope));
});

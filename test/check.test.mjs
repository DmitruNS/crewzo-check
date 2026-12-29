import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  normalizeStore,
  extractScriptTags,
  classify,
  handle,
  ALLOWED_ORIGIN,
  MAX_REDIRECTS,
} from '../src/check.js';

const FIXTURES = fileURLToPath(new URL('./fixtures/', import.meta.url));
const req = (q, origin = ALLOWED_ORIGIN, method = 'GET') =>
  new Request(`https://w.example.workers.dev/check?store=${encodeURIComponent(q)}`, {
    method,
    headers: origin ? { Origin: origin, 'CF-Connecting-IP': '198.51.100.7' } : {},
  });
const htmlRes = (body, status = 200, headers = {}) =>
  new Response(body, { status, headers: { 'Content-Type': 'text/html', ...headers } });
const SHOP_PAGE = `<html><head><script src="//cdn.shopify.com/x.js"></script><script>
(function() {
  var isLoaded = false;
  function asyncLoad() {
    if (isLoaded) return;
    isLoaded = true;
    var urls = ["https:\\/\\/app.example.com\\/w.js?shop=s.myshopify.com","https:\\/\\/cdn.shopify.com\\/proxy\\/ab12\\/web.example.net\\/a.js?shop=s.myshopify.com"];
    for (var i = 0; i < urls.length; i++) {}
  };
})();</script></head></html>`;

test('normalizeStore accepts public hosts in any common form', () => {
  assert.equal(normalizeStore('Store.COM'), 'store.com');
  assert.equal(normalizeStore(' https://www.store.com/products/x?y=1 '), 'www.store.com');
  assert.equal(normalizeStore('http://shop.example.rs/'), 'shop.example.rs');
  assert.equal(normalizeStore('my-shop.myshopify.com.'), 'my-shop.myshopify.com');
});

test('normalizeStore rejects what is not a public hostname', () => {
  for (const bad of ['', 'localhost', 'http://localhost:8080', '127.0.0.1', '10.0.0.1', '[::1]',
    'store.com:8443', 'user:pw@store.com', 'ftp://store.com', 'printer.local', 'a..b.com',
    '-bad.com', 'x.internal', 'javascript:alert(1)', 'nodots', 'a.b.123', 'x'.repeat(301)]) {
    assert.equal(normalizeStore(bad), null, bad);
  }
  assert.equal(normalizeStore(undefined), null);
});

test('extractScriptTags reads asyncLoad urls and unwraps the Shopify CDN proxy', () => {
  const tags = extractScriptTags(SHOP_PAGE);
  assert.deepEqual(tags.map((t) => [t.host, t.via]), [
    ['app.example.com', null],
    ['web.example.net', 'cdn.shopify.com'],
  ]);
});

test('classify: password page, not Shopify, Shopify without script tags', () => {
  const pw = '<form method="post" action="/fr/password"><input type="password" name="password"></form>';
  assert.equal(classify(pw).status, 'password_protected');
  assert.equal(classify('<html>Hello</html>').status, 'not_shopify');
  const clean = classify('<html><link href="https://cdn.shopify.com/s.css"></html>');
  assert.deepEqual([clean.status, clean.script_tags.length], ['ok', 0]);
});

test('classify agrees with shopify-scripttag-check on its example pages', () => {
  // test/fixtures/*.html are the example pages of github.com/DmitruNS/shopify-scripttag-check.
  const shop = classify(readFileSync(`${FIXTURES}storefront.html`, 'utf8'));
  assert.equal(shop.status, 'ok');
  assert.deepEqual(shop.script_tags.map((t) => t.host), ['cdn.reviews-app.example', 'widgets.chat-app.example']);
  assert.equal(classify(readFileSync(`${FIXTURES}password.html`, 'utf8')).status, 'password_protected');
});

test('CORS: only https://crewzo.dev, preflight answered, wrong method and path refused', async () => {
  const fetchNever = () => assert.fail('must not fetch');
  for (const o of [null, 'https://evil.example', 'http://crewzo.dev', 'https://crewzo.dev.evil.example']) {
    const r = await handle(req('store.com', o), {}, null, { fetch: fetchNever, cache: null });
    assert.equal(r.status, 403, String(o));
    assert.equal(r.headers.get('Access-Control-Allow-Origin'), ALLOWED_ORIGIN);
  }
  const pre = await handle(req('store.com', ALLOWED_ORIGIN, 'OPTIONS'), {}, null, { fetch: fetchNever, cache: null });
  assert.equal(pre.status, 204);
  const post = await handle(req('store.com', ALLOWED_ORIGIN, 'POST'), {}, null, { fetch: fetchNever, cache: null });
  assert.equal(post.status, 405);
  const other = await handle(new Request('https://w.example.workers.dev/', { headers: { Origin: ALLOWED_ORIGIN } }), {}, null, { fetch: fetchNever, cache: null });
  assert.equal(other.status, 404);
  const bad = await handle(req('localhost'), {}, null, { fetch: fetchNever, cache: null });
  assert.equal(bad.status, 400);
});

test('redirects: followed to public https hosts, refused to IPs, http and ports, capped', async () => {
  const chain = (locs) => {
    let i = 0;
    return async () => (i < locs.length ? new Response(null, { status: 301, headers: { Location: locs[i++] } }) : htmlRes(SHOP_PAGE));
  };
  let r = await (await handle(req('store.com'), {}, null, { fetch: chain(['https://www.store.com/']), cache: null })).json();
  assert.deepEqual([r.status, r.final_host, r.script_tags.length], ['ok', 'www.store.com', 2]);
  for (const loc of ['https://127.0.0.1/', 'http://www.store.com/', 'https://www.store.com:8443/', 'https://printer.local/']) {
    r = await (await handle(req('store.com'), {}, null, { fetch: chain([loc]), cache: null })).json();
    assert.equal(r.status, 'unreachable', loc);
  }
  const many = Array.from({ length: MAX_REDIRECTS + 1 }, (_, k) => `https://h${k}.store.com/`);
  r = await (await handle(req('store.com'), {}, null, { fetch: chain(many), cache: null })).json();
  assert.equal(r.status, 'unreachable');
  r = await (await handle(req('store.com'), {}, null, { fetch: async () => htmlRes('gone', 404), cache: null })).json();
  assert.equal(r.status, 'unreachable');
  r = await (await handle(req('store.com'), {}, null, { fetch: async () => { throw new Error('dns'); }, cache: null })).json();
  assert.equal(r.status, 'unreachable');
});

test('rate limit by IP returns 429 without fetching', async () => {
  let key = null;
  const env = { RATE_LIMITER: { limit: async (o) => { key = o.key; return { success: false }; } } };
  const r = await handle(req('store.com'), env, null, { fetch: () => assert.fail('no fetch'), cache: null });
  assert.equal(r.status, 429);
  assert.equal(key, '198.51.100.7');
});

test('cache: second check of the same store is served from cache, failures are not cached', async () => {
  const store = new Map();
  const cache = {
    match: async (k) => (store.has(k.url) ? new Response(store.get(k.url)) : undefined),
    put: async (k, v) => { store.set(k.url, await v.text()); },
  };
  let calls = 0;
  const f = async () => { calls++; return htmlRes(SHOP_PAGE); };
  const a = await handle(req('store.com'), {}, null, { fetch: f, cache });
  const b = await handle(req('https://STORE.com/x'), {}, null, { fetch: f, cache });
  assert.deepEqual([a.headers.get('X-Check-Cache'), b.headers.get('X-Check-Cache'), calls], ['MISS', 'HIT', 1]);
  assert.deepEqual(await b.json(), await a.json());
  const before = store.size;
  await handle(req('down.example.org'), {}, null, { fetch: async () => htmlRes('x', 500), cache });
  assert.equal(store.size, before);
});

test('reading stops at 2 MB on a page without asyncLoad', async () => {
  let pulled = 0;
  const big = new ReadableStream({
    pull(c) { pulled += 100_000; c.enqueue(new TextEncoder().encode('a'.repeat(100_000))); },
  });
  const r = await (await handle(req('store.com'), {}, null, { fetch: async () => new Response(big, { status: 200 }), cache: null })).json();
  assert.equal(r.status, 'not_shopify');
  assert.ok(pulled <= 2_200_000, String(pulled));
});

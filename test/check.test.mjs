import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  normalizeStore,
  extractScriptTags,
  classify,
  handle,
  isPrivateAddress,
  isShopifyAddress,
  LoaderScan,
  shopifyHostCheck,
  ALLOWED_ORIGIN,
  DOH_URL,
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

// Shopify addresses from help.shopify.com (A 23.227.38.65, .32, .74) and the live DoH answers of 29.12.2026.
const SHOPIFY_A = ['23.227.38.65'];
const SHOPIFY_AAAA = ['2620:127:f00f:5::'];

/**
 * A fake network: DNS-over-HTTPS answers come from `dns` (name -> { A, AAAA, CNAME, Status }),
 * names not in the table resolve to a Shopify address; every other request goes to `page`.
 * `hosts` lists the hosts that got a page request, `names` the names that were resolved.
 */
function network(page, dns = {}) {
  const hosts = [];
  const names = [];
  const fetch = async (input, init = {}) => {
    const url = new URL(typeof input === 'string' ? input : input.url);
    if (url.href.startsWith(DOH_URL + '?')) {
      assert.equal(new Headers(init.headers).get('Accept'), 'application/dns-json');
      const name = url.searchParams.get('name');
      const type = url.searchParams.get('type');
      names.push(`${name} ${type}`);
      const entry = dns[name] || { A: SHOPIFY_A, AAAA: SHOPIFY_AAAA };
      if (entry.httpStatus) return new Response('error', { status: entry.httpStatus });
      if (entry.throws) throw new Error('doh down');
      const Answer = [];
      if (entry.CNAME) Answer.push({ name, type: 5, TTL: 300, data: entry.CNAME + '.' });
      const code = type === 'A' ? 1 : 28;
      for (const data of entry[type] || []) Answer.push({ name: entry.CNAME || name, type: code, TTL: 60, data });
      const body = { Status: entry[`Status${type}`] ?? entry.Status ?? 0, Answer: Answer.length ? Answer : undefined };
      return new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/dns-json' } });
    }
    hosts.push(url.hostname);
    return page(url, init);
  };
  return { fetch, hosts, names };
}
const shop = () => network(async () => htmlRes(SHOP_PAGE));
const check = async (store, net, env = {}) => (await handle(req(store), env, null, { fetch: net.fetch, cache: null })).json();

test('normalizeStore accepts public hosts in any common form', () => {
  assert.equal(normalizeStore('Store.COM'), 'store.com');
  assert.equal(normalizeStore(' https://www.store.com/products/x?y=1 '), 'www.store.com');
  assert.equal(normalizeStore('http://shop.example.rs/'), 'shop.example.rs');
  assert.equal(normalizeStore('my-shop.myshopify.com.'), 'my-shop.myshopify.com');
});

test('normalizeStore rejects what is not a public hostname', () => {
  for (const bad of ['', 'localhost', 'http://localhost:8080', '127.0.0.1', '10.0.0.1', '[::1]',
    'store.com:8443', 'user:pw@store.com', 'ftp://store.com', 'printer.local', 'a..b.com',
    '-bad.com', 'x.internal', 'javascript:alert(1)', 'nodots', 'a.b.123', 'x'.repeat(301),
    // Other spellings of 127.0.0.1 that URL parsing turns into an IP address.
    '0x7f.1', '0x7f000001', '2130706433', '017700000001', '127.1', '[::ffff:7f00:1]', '[::ffff:127.0.0.1]']) {
    assert.equal(normalizeStore(bad), null, bad);
  }
  assert.equal(normalizeStore(undefined), null);
});

test('IP spellings of loopback are refused with 400 and no request at all', async () => {
  for (const s of ['0x7f.1', '2130706433', '127.1', '[::ffff:7f00:1]']) {
    const net = network(() => assert.fail('no page'));
    const r = await handle(req(s), {}, null, { fetch: net.fetch, cache: null });
    assert.equal(r.status, 400, s);
    assert.deepEqual([net.names.length, net.hosts.length], [0, 0], s);
  }
});

test('isShopifyAddress: only 23.227.38.0/24 and 2620:127:f000::/44', () => {
  for (const ip of ['23.227.38.0', '23.227.38.32', '23.227.38.65', '23.227.38.74', '23.227.38.255']) {
    assert.equal(isShopifyAddress('A', ip), true, ip);
  }
  for (const ip of ['23.227.37.255', '23.227.39.0', '23.227.32.1', '18.172.1.1', '127.0.0.1', '10.0.0.1', '', '23.227.38', '23.227.38.256']) {
    assert.equal(isShopifyAddress('A', ip), false, ip);
  }
  for (const ip of ['2620:127:f00f:5::', '2620:0127:f00f:e::', '2620:127:f000::', '2620:127:f00f:ffff:ffff:ffff:ffff:ffff']) {
    assert.equal(isShopifyAddress('AAAA', ip), true, ip);
  }
  for (const ip of ['2620:127:f010::', '2620:127:efff::', '2620:128:f00f:5::', '::1', '::', 'fd00::1', 'fe80::1',
    '::ffff:23.227.38.65', '2620:127:f00f:5::1::', 'zz::1']) {
    assert.equal(isShopifyAddress('AAAA', ip), false, ip);
  }
});

test('isPrivateAddress: loopback, private, link-local, CGNAT, multicast, ULA, mapped', () => {
  for (const ip of ['0.0.0.0', '10.1.2.3', '127.0.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.255',
    '192.168.1.1', '100.64.0.1', '100.127.255.255', '224.0.0.1', '255.255.255.255', 'bad']) {
    assert.equal(isPrivateAddress('A', ip), true, ip);
  }
  for (const ip of ['172.15.0.1', '172.32.0.1', '100.63.0.1', '100.128.0.1', '23.227.38.65', '8.8.8.8']) {
    assert.equal(isPrivateAddress('A', ip), false, ip);
  }
  for (const ip of ['::', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'ff02::1', 'bad']) {
    assert.equal(isPrivateAddress('AAAA', ip), true, ip);
  }
  for (const ip of ['2620:127:f00f:5::', '2001:4860:4860::8888']) {
    assert.equal(isPrivateAddress('AAAA', ip), false, ip);
  }
});

test('shopifyHostCheck: every A and AAAA answer has to be Shopify; DNS failures are unknown', async () => {
  const cases = [
    [{ A: ['23.227.38.74'], AAAA: ['2620:127:f00f:e::'], CNAME: 'shops.myshopify.com' }, 'shopify'],
    [{ A: ['23.227.38.32'], AAAA: [] }, 'shopify'],
    [{ A: [], AAAA: ['2620:127:f00f:5::'] }, 'shopify'],
    [{ A: ['23.227.38.65', '18.172.1.1'], AAAA: [] }, 'other'],
    [{ A: ['23.227.38.65'], AAAA: ['fd00::1'] }, 'other'],
    [{ A: ['18.172.1.1'], AAAA: [], CNAME: 'ingress.olympus.gymsharkapps.io' }, 'other'],
    [{ Status: 3 }, 'dns_error'],
    [{ Status: 2 }, 'dns_error'],
    [{ A: ['23.227.38.65'], StatusAAAA: 2 }, 'dns_error'],
    [{ AAAA: ['2620:127:f00f:5::'], StatusA: 2 }, 'dns_error'],
    [{ A: [], AAAA: [] }, 'dns_error'],
    [{ httpStatus: 503 }, 'dns_error'],
    [{ throws: true }, 'dns_error'],
  ];
  for (const [entry, want] of cases) {
    const net = network(() => assert.fail('no page'), { 'h.example.com': entry });
    assert.equal(await shopifyHostCheck('h.example.com', net.fetch), want, JSON.stringify(entry));
    assert.deepEqual(net.names.sort(), ['h.example.com A', 'h.example.com AAAA']);
  }
});

test('allowlist: hosts that resolve outside Shopify get not_shopify without a request to the host', async () => {
  const dns = {
    '127.0.0.1.nip.io': { A: ['127.0.0.1'] },
    '169.254.169.254.nip.io': { A: ['169.254.169.254'] },
    '10.0.0.1.nip.io': { A: ['10.0.0.1'] },
    '100.64.0.1.nip.io': { A: ['100.64.0.1'] },
    'localtest.me': { A: ['127.0.0.1'], AAAA: ['::1'] },
    'ula.example.com': { AAAA: ['fd00::1'] },
    'ipv6-local.example.com': { AAAA: ['fe80::1'] },
    'mixed.example.com': { A: ['23.227.38.65', '10.0.0.1'] },
    'example.com': { A: ['93.184.215.14'], AAAA: ['2606:2800:21f:cb07:6820:80da:af6b:8b2c'] },
  };
  for (const store of Object.keys(dns)) {
    const net = network(() => assert.fail(`page request to ${store}`), dns);
    const r = await check(store, net);
    assert.deepEqual([r.status, r.final_host, r.script_tags.length], ['not_shopify', store, 0], store);
    assert.equal(net.hosts.length, 0, store);
  }
});

test('allowlist: a *.myshopify.com store and a custom domain on Shopify are checked', async () => {
  const dns = {
    'demo-store.myshopify.com': { A: ['23.227.38.74'], AAAA: ['2620:127:f00f:e::'], CNAME: 'shops.myshopify.com' },
    'www.store.rs': { A: ['23.227.38.74'], AAAA: ['2620:127:f00f:e::'], CNAME: 'shops.myshopify.com' },
    'store.rs': { A: ['23.227.38.32'] },
  };
  for (const store of Object.keys(dns)) {
    const net = network(async () => htmlRes(SHOP_PAGE), dns);
    const r = await check(store, net);
    assert.deepEqual([r.status, r.final_host, r.script_tags.length], ['ok', store, 2], store);
    assert.deepEqual(net.hosts, [store]);
  }
});

test('allowlist: a store whose DNS fails is unreachable and not requested', async () => {
  for (const entry of [{ Status: 3 }, { httpStatus: 500 }, { throws: true }, { A: ['23.227.38.65'], StatusAAAA: 2 }]) {
    const net = network(() => assert.fail('no page'), { 'gone.example.org': entry });
    const r = await check('gone.example.org', net);
    assert.equal(r.status, 'unreachable', JSON.stringify(entry));
    assert.equal(net.hosts.length, 0);
  }
});

test('allowlist: every redirect target is resolved first; a target outside Shopify is not requested', async () => {
  const dns = {
    'store.com': { A: ['23.227.38.65'] },
    'www.store.com': { A: ['18.172.1.1'], CNAME: 'ingress.olympus.gymsharkapps.io' },
    'rebind.example.com': { A: ['127.0.0.1'] },
  };
  for (const target of ['www.store.com', 'rebind.example.com']) {
    const net = network(async (url) => new Response(null, { status: 301, headers: { Location: `https://${target}/` } }), dns);
    const r = await check('store.com', net);
    assert.deepEqual([r.status, r.final_host], ['not_shopify', target], target);
    assert.deepEqual(net.hosts, ['store.com'], target);
    assert.ok(net.names.includes(`${target} A`) && net.names.includes(`${target} AAAA`), target);
  }
});

test('classify: password page, not Shopify, Shopify without script tags', () => {
  const pw = '<form method="post" action="/fr/password"><input type="password" name="password"></form>';
  assert.equal(classify(pw).status, 'password_protected');
  assert.equal(classify('<html>Hello</html>').status, 'not_shopify');
  const clean = classify('<html><link href="https://cdn.shopify.com/s.css"></html>');
  assert.deepEqual([clean.status, clean.script_tags.length], ['ok', 0]);
});

test('extractScriptTags reads asyncLoad urls and unwraps the Shopify CDN proxy', () => {
  const tags = extractScriptTags(SHOP_PAGE);
  assert.deepEqual(tags.map((t) => [t.host, t.via]), [
    ['app.example.com', null],
    ['web.example.net', 'cdn.shopify.com'],
  ]);
});

test('classify agrees with shopify-scripttag-check on its example pages', () => {
  // test/fixtures/*.html are the example pages of github.com/DmitruNS/shopify-scripttag-check.
  const page = classify(readFileSync(`${FIXTURES}storefront.html`, 'utf8'));
  assert.equal(page.status, 'ok');
  assert.deepEqual(page.script_tags.map((t) => t.host), ['cdn.reviews-app.example', 'widgets.chat-app.example']);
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

test('redirects: followed to public https Shopify hosts, refused to IPs, http and ports, capped', async () => {
  const chain = (locs) => {
    let i = 0;
    return network(async () => (i < locs.length ? new Response(null, { status: 301, headers: { Location: locs[i++] } }) : htmlRes(SHOP_PAGE)));
  };
  let r = await check('store.com', chain(['https://www.store.com/']));
  assert.deepEqual([r.status, r.final_host, r.script_tags.length], ['ok', 'www.store.com', 2]);
  for (const loc of ['https://127.0.0.1/', 'https://0x7f.1/', 'http://www.store.com/', 'https://www.store.com:8443/', 'https://printer.local/']) {
    const net = chain([loc]);
    r = await check('store.com', net);
    assert.equal(r.status, 'unreachable', loc);
    assert.deepEqual(net.hosts, ['store.com'], loc);
  }
  const many = Array.from({ length: MAX_REDIRECTS + 1 }, (_, k) => `https://h${k}.store.com/`);
  r = await check('store.com', chain(many));
  assert.equal(r.status, 'unreachable');
  r = await check('store.com', network(async () => htmlRes('gone', 404)));
  assert.equal(r.status, 'unreachable');
  r = await check('store.com', network(async () => { throw new Error('connect'); }));
  assert.equal(r.status, 'unreachable');
});

test('rate limit by IP returns 429 without resolving or fetching', async () => {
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
  const net = shop();
  const a = await handle(req('store.com'), {}, null, { fetch: net.fetch, cache });
  const b = await handle(req('https://STORE.com/x'), {}, null, { fetch: net.fetch, cache });
  assert.deepEqual([a.headers.get('X-Check-Cache'), b.headers.get('X-Check-Cache'), net.hosts.length], ['MISS', 'HIT', 1]);
  assert.deepEqual(await b.json(), await a.json());
  const before = store.size;
  await handle(req('down.example.org'), {}, null, { fetch: network(async () => htmlRes('x', 500)).fetch, cache });
  await handle(req('nxdomain.example.org'), {}, null, { fetch: network(() => assert.fail('no page'), { 'nxdomain.example.org': { Status: 3 } }).fetch, cache });
  assert.equal(store.size, before);
  await handle(req('localtest.me'), {}, null, { fetch: network(() => assert.fail('no page'), { 'localtest.me': { A: ['127.0.0.1'] } }).fetch, cache });
  assert.equal(store.size, before + 1);
});

test('reading stops at 2 MB on a page without asyncLoad', async () => {
  let pulled = 0;
  const big = new ReadableStream({
    pull(c) { pulled += 100_000; c.enqueue(new TextEncoder().encode('a'.repeat(100_000))); },
  });
  const r = await check('store.com', network(async () => new Response(big, { status: 200 })));
  assert.equal(r.status, 'not_shopify');
  assert.ok(pulled <= 2_200_000, String(pulled));
});

// Before the loader: a bare mention, and a "function asyncLoad() {" that isn't followed by "var urls".
const EARLY = `<script>window.x = 'asyncLoad'; function asyncLoad() { return 1; } ${'z'.repeat(500)}</script>`;
const piecesOf = (text, size) => {
  const out = [];
  for (let i = 0; i < text.length; i += size) out.push(text.slice(i, i + size));
  return out;
};

test('reader finds the loader after early mentions, split at any piece size, and stops right after it', async () => {
  const enc = new TextEncoder();
  const page = `<html>${EARLY}${'x'.repeat(70_000)}${SHOP_PAGE}${'y'.repeat(1_500_000)}`;
  for (const size of [7, 4096, 65_536]) {
    let pulled = 0;
    const bytes = enc.encode(page);
    const body = new ReadableStream({
      pull(c) {
        if (pulled >= bytes.length) return c.close();
        c.enqueue(bytes.subarray(pulled, pulled + size));
        pulled += size;
      },
    });
    const r = await check('store.com', network(async () => new Response(body, { status: 200 })));
    assert.deepEqual([r.status, r.script_tags.length], ['ok', 2], String(size));
    const end = page.indexOf(SHOP_PAGE) + SHOP_PAGE.length;
    assert.ok(pulled < end + 2 * size, `${size}: pulled ${pulled} of ${page.length}, block ends at ${end}`);
  }
});

test('LoaderScan looks at each character a bounded number of times, whatever comes before the loader', () => {
  // 2 000 bare mentions and false starts spread over 1.5 MB, then the loader at the very end.
  const filler = (EARLY + 'q'.repeat(150)).repeat(2_000);
  const page = filler + 'w'.repeat(1_500_000 - filler.length) + SHOP_PAGE;
  for (const size of [16_384, 65_536]) {
    const scan = new LoaderScan();
    let done = false;
    for (const piece of piecesOf(page, size)) if ((done = scan.push(piece))) break;
    assert.equal(done, true, String(size));
    assert.ok(scan.scanned <= 2 * page.length, `${size}: scanned ${scan.scanned} for ${page.length}`);
  }
  // No loader at all: every piece is searched once, plus the overlap.
  const none = new LoaderScan();
  const plain = 'a'.repeat(1_000_000);
  for (const piece of piecesOf(plain, 16_384)) assert.equal(none.push(piece), false);
  assert.ok(none.scanned <= plain.length + 64 * 62, String(none.scanned));
});

// A page streamed in pieces of `size` bytes; `pulled()` tells how many bytes the reader asked for.
const streamed = (page, size) => {
  const bytes = new TextEncoder().encode(page);
  let pulled = 0;
  const body = new ReadableStream({
    pull(c) {
      if (pulled >= bytes.length) return c.close();
      c.enqueue(bytes.subarray(pulled, pulled + size));
      pulled += size;
    },
  });
  return { body, pulled: () => pulled };
};
const CDN = '<html><head><script src="//cdn.shopify.com/x.js"></script>';
const loaderOf = (host) => `function asyncLoad(){var urls=["https://${host}/a.js"];for(;;){}}`;

test('reader reads past a start ASYNC_LOAD does not take and stops after the real loader', async () => {
  // ASYNC_LOAD takes only "asyncLoad()" and "var urls" at most 400 characters after "{".
  const notLoaders = {
    'space in the parentheses': 'function asyncLoad( ) {var urls=["https://g.example.com/g.js"];',
    'var urls 401 characters after {': `function asyncLoad(){${' '.repeat(401)}var urls=["https://f.example.com/f.js"];`,
  };
  for (const [name, first] of Object.entries(notLoaders)) {
    const page = CDN + first + '<div>p</div>'.repeat(10_000) + loaderOf('a.example.com') + 'y'.repeat(1_500_000);
    assert.deepEqual(classify(page).script_tags.map((t) => t.host), ['a.example.com'], name);
    for (const size of [7, 4096, 16_384]) {
      const s = streamed(page, size);
      const r = await check('store.com', network(async () => new Response(s.body, { status: 200 })));
      assert.deepEqual([r.status, r.script_tags.map((t) => t.host)], ['ok', ['a.example.com']], `${name}, ${size}`);
      const end = page.indexOf(loaderOf('a.example.com')) + loaderOf('a.example.com').length;
      assert.ok(s.pulled() < end + 2 * size, `${name}, ${size}: pulled ${s.pulled()}, loader ends at ${end}`);
    }
  }
});

test('LoaderScan: "var urls = [" 400 characters after "{" is the loader, 401 is not, cut anywhere', () => {
  const at = (gap) => `function asyncLoad(){${'x'.repeat(gap)}var \n urls\t=\n [ "https://a.example.com/a.js" ] \n;`;
  for (const size of [1, 2, 3, 7, 64, 65]) {
    for (const [gap, loader] of [[399, true], [400, true], [401, false]]) {
      const page = at(gap) + 'tail';
      assert.equal(extractScriptTags(page) !== null, loader, `ASYNC_LOAD, gap ${gap}`);
      const scan = new LoaderScan();
      let seen = 0;
      let doneAt = -1;
      for (const piece of piecesOf(page, size)) {
        seen += piece.length;
        if (scan.push(piece)) { doneAt = seen; break; }
      }
      if (loader) {
        assert.ok(doneAt >= at(gap).length && doneAt < at(gap).length + size, `${size}, gap ${gap}: done at ${doneAt}`);
      } else {
        assert.equal(doneAt, -1, `${size}, gap ${gap}`);
      }
    }
    // A start within the first 400 characters of a false start is looked at too.
    const nested = `function asyncLoad(){${'x'.repeat(300)}${at(300)}`;
    const scan = new LoaderScan();
    let seen = 0;
    for (const piece of piecesOf(nested + 'tail', size)) {
      seen += piece.length;
      if (scan.push(piece)) break;
    }
    assert.ok(seen >= nested.length && seen < nested.length + size, `${size}, nested: done at ${seen}`);
  }
});

test('a list that is not JSON: reading goes on, and the answer is the one for the whole page', async () => {
  const page = CDN + 'function asyncLoad(){var urls=["https://a.example.com/a.js",];' + 'z'.repeat(100_000) +
    '<form method="post" action="/password"><input type="password" name="password"></form></html>';
  assert.equal(classify(page).status, 'password_protected');
  for (const size of [7, 4096]) {
    const s = streamed(page, size);
    const r = await check('store.com', network(async () => new Response(s.body, { status: 200 })));
    assert.equal(r.status, 'password_protected', String(size));
  }
});

test('LoaderScan stays linear on long whitespace inside "var urls = [" and on many starts in one piece', () => {
  const spaced = 'function asyncLoad(){var' + ' '.repeat(1_000_000) + 'urls' + '\n'.repeat(200_000) + '= [];';
  assert.notEqual(extractScriptTags(spaced), null);
  const scan = new LoaderScan();
  let done = false;
  for (const piece of piecesOf(spaced, 16_384)) if ((done = scan.push(piece))) break;
  assert.equal(done, true);
  assert.ok(scan.scanned <= 2 * spaced.length, `scanned ${scan.scanned} for ${spaced.length}`);
  // 3 000 false starts in one piece and no "v" for 2 MB after them, then the loader. Looking for
  // "var urls" past the first 400 characters of each start would cross those 2 MB 3 000 times:
  // on 29.12.2026 that took 122 ms against 0.7 ms for a page of the same length without false starts
  // (the scan as it is: 5.7 ms against 1.2 ms).
  const starts = 'function asyncLoad(){ return 1; }'.concat('q'.repeat(500)).repeat(3_000);
  const page = starts + 'w'.repeat(2_000_000) + SHOP_PAGE;
  const plain = 'q'.repeat(starts.length) + 'w'.repeat(2_000_000) + SHOP_PAGE;
  const median = (text) => {
    const runs = [];
    for (let i = 0; i < 3; i++) {
      const scan = new LoaderScan();
      const t0 = performance.now();
      assert.equal(scan.push(text), true);
      runs.push(performance.now() - t0);
      assert.ok(scan.scanned <= 2 * text.length, `scanned ${scan.scanned} for ${text.length}`);
    }
    return runs.sort((a, b) => a - b)[1];
  };
  const [many, none] = [median(page), median(plain)];
  assert.ok(many < 5 * none + 20, `${many.toFixed(1)} ms with false starts, ${none.toFixed(1)} ms without`);
});

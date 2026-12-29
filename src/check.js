// crewzo-check: lists the script tags a public Shopify storefront still loads.
// Same detection as shopify-scripttag-check (store mode). Nothing is stored.

export const ALLOWED_ORIGIN = 'https://crewzo.dev';
export const MAX_BYTES = 2_000_000;
export const MAX_REDIRECTS = 3;
export const CACHE_SECONDS = 600;
const FETCH_TIMEOUT_MS = 10_000;
const USER_AGENT =
  'Mozilla/5.0 (compatible; crewzo-check/1.0; +https://crewzo.dev/scripttags/)';

// Shopify's content_for_header loads script tags through asyncLoad(): var urls = ["https:\/\/...", ...];
export const ASYNC_LOAD =
  /function\s+asyncLoad\s*\(\)\s*\{[\s\S]{0,400}?var\s+urls\s*=\s*(\[[\s\S]*?\])\s*;/;
// A closed store answers every page with its /password page (optionally under a locale prefix).
export const PASSWORD_FORM =
  /<form\b[^>]*\baction=["'](?:https?:\/\/[^"'/]+)?(?:\/[a-z]{2}(?:-[A-Za-z]{2})?)?\/password["']/i;
export const PASSWORD_INPUT = /<input\b[^>]*\bname=["']password["']/i;
const SHOPIFY_PROXY = /^\/proxy\/[0-9a-f]+\/([a-z0-9.-]+)\//i;

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/** Returns a lowercase public hostname from user input, or null if it is not one. */
export function normalizeStore(input) {
  if (typeof input !== 'string') return null;
  let raw = input.trim().toLowerCase();
  if (!raw || raw.length > 300) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(raw)) raw = 'https://' + raw;
  let url;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  if (url.username || url.password || url.port) return null;
  return publicHostname(url.hostname);
}

export function publicHostname(host) {
  const h = String(host).replace(/\.$/, '').toLowerCase();
  if (h.length > 253 || !h.includes('.')) return null;
  if (/^[\d.]+$/.test(h) || h.includes(':') || h.startsWith('[')) return null;
  const labels = h.split('.');
  if (!labels.every((l) => LABEL.test(l))) return null;
  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld)) return null;
  if (['localhost', 'local', 'internal', 'lan', 'home', 'test', 'invalid', 'example', 'onion'].includes(tld)) {
    return null;
  }
  return h;
}

export function looksLikeShopify(html) {
  return (
    html.includes('cdn.shopify.com') ||
    html.includes('Shopify.shop') ||
    html.includes('shopify-digital-wallet')
  );
}

export function isPasswordPage(html) {
  return PASSWORD_FORM.test(html) && PASSWORD_INPUT.test(html);
}

/** Script tags from a storefront page, or null when the page has no asyncLoad block. */
export function extractScriptTags(html) {
  const m = ASYNC_LOAD.exec(html);
  if (!m) return null;
  let urls;
  try {
    urls = JSON.parse(m[1]);
  } catch {
    return null;
  }
  if (!Array.isArray(urls)) return null;
  const out = [];
  for (const item of urls) {
    if (typeof item !== 'string') continue;
    const full = item.startsWith('//') ? 'https:' + item : item;
    let u;
    try {
      u = new URL(full);
    } catch {
      continue;
    }
    let host = u.hostname;
    let via = null;
    const proxied = host === 'cdn.shopify.com' ? SHOPIFY_PROXY.exec(u.pathname) : null;
    if (proxied) {
      via = host;
      host = proxied[1].toLowerCase();
    }
    out.push({ host, via, url: u.href });
  }
  return out;
}

/** Classifies a fetched page the same way shopify-scripttag-check does. */
export function classify(html) {
  const tags = extractScriptTags(html);
  if (tags !== null) return { status: 'ok', script_tags: tags };
  if (isPasswordPage(html)) return { status: 'password_protected', script_tags: [] };
  if (!looksLikeShopify(html)) return { status: 'not_shopify', script_tags: [] };
  return { status: 'ok', script_tags: [] };
}

// The scan below mirrors ASYNC_LOAD piece by piece: the same start, "var urls = [" beginning at most
// 400 characters after the loader's "{", then the first "]" followed by ";".
const LOADER_START = /function\s+asyncLoad\s*\(\)\s*\{/;
const LOADER_GAP = 400;
const URLS_AT = /var\s+urls\s*=\s*\[/y;
// "var urls = [" cut off by the end of what has arrived so far, from its "v" to the end.
const URLS_CUT = /v(?:a(?:r(?:\s+(?:u(?:r(?:l(?:s\s*(?:=\s*)?)?)?)?)?)?)?)?$/y;
const LOADER_END = /\]\s*;/;
const OVERLAP = 64;

/** Where "var urls = [" starts within the first 400 characters of `head`: 'cut' if it may still arrive. */
function findUrls(head) {
  const zone = head.length > LOADER_GAP + 1 ? head.slice(0, LOADER_GAP + 1) : head;
  for (let at = zone.indexOf('v'); at !== -1; at = zone.indexOf('v', at + 1)) {
    URLS_AT.lastIndex = at;
    if (URLS_AT.test(head)) return { at, end: URLS_AT.lastIndex };
    URLS_CUT.lastIndex = at;
    if (URLS_CUT.test(head)) return { at, cut: true };
  }
  return head.length <= LOADER_GAP ? { cut: true } : null;
}

/**
 * Tells while the page is still arriving where the asyncLoad block ends, so reading can stop.
 * Each piece is looked at once (plus a 64-character overlap with the previous one), and the page is
 * never searched as a whole: searching a string grown with `+=` makes V8 copy all of it on every
 * search. Three steps, the same as ASYNC_LOAD: "function asyncLoad() {", then "var urls = [" starting
 * within the next 400 characters (otherwise this start is dropped and the search goes on after it),
 * then the "];" that closes the list. A true answer only says where to look: the reader stops once
 * ASYNC_LOAD itself reads the list from what has arrived.
 * `scanned` counts the characters searched, so tests can check that the work stays linear.
 */
export class LoaderScan {
  constructor() {
    this.state = 'start';
    this.carry = '';
    this.head = '';
    this.scanned = 0;
  }

  /** Feeds the next decoded piece; true once the block is complete. */
  push(piece) {
    if (this.state === 'found') return true;
    let text = this.carry + piece;
    this.carry = '';
    for (;;) {
      if (this.state === 'start') {
        const m = LOADER_START.exec(text);
        if (!m) {
          this.scanned += text.length;
          this.carry = text.slice(-OVERLAP);
          return false;
        }
        this.scanned += m.index + m[0].length;
        this.state = 'urls';
        this.head = '';
        text = text.slice(m.index + m[0].length);
      }
      if (this.state === 'urls') {
        const head = this.head + text;
        const u = findUrls(head);
        if (u && !u.cut) {
          this.scanned += u.end;
          this.state = 'end';
          this.head = '';
          text = head.slice(u.end);
        } else if (u) {
          // Wait for more. A cut-off "var urls =" keeps one space for each run of whitespace.
          this.scanned += head.length;
          this.head = u.at === undefined ? head : head.slice(0, u.at) + head.slice(u.at).replace(/\s+/g, ' ');
          return false;
        } else {
          // Not the loader: look for the next start in what came after its "{".
          this.scanned += LOADER_GAP + 1;
          this.state = 'start';
          this.head = '';
          text = head;
          continue;
        }
      }
      if (this.state === 'end') {
        this.scanned += text.length;
        if (LOADER_END.test(text)) {
          this.state = 'found';
          return true;
        }
        this.carry = text.slice(-OVERLAP);
        return false;
      }
    }
  }
}

async function readUntilFound(response) {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const scan = new LoaderScan();
  const parts = [];
  let watching = true;
  let bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    const piece = decoder.decode(value, { stream: true });
    parts.push(piece);
    if (watching && scan.push(piece)) {
      // A complete block within what has arrived is the block ASYNC_LOAD finds in the whole page, so
      // stopping here gives the same answer. When ASYNC_LOAD cannot read it (the list is not JSON),
      // the answer depends on the rest of the page: read on to the end.
      const html = parts.join('');
      if (extractScriptTags(html) !== null) {
        await reader.cancel().catch(() => {});
        return html;
      }
      watching = false;
    }
    if (bytes >= MAX_BYTES) break;
  }
  await reader.cancel().catch(() => {});
  return parts.join('');
}

// Only Shopify storefronts are fetched. Before every request (and every redirect) the host is
// resolved over DNS-over-HTTPS, and every A and AAAA answer has to be a Shopify address:
// - IPv4 23.227.38.0/24: Shopify's help page for connecting a domain gives A 23.227.38.65 and says
//   the last number can differ (23.227.38.32 as an example; 23.227.38.36 and .65 to .74 are listed).
//   https://help.shopify.com/en/manual/domains/add-a-domain/connecting-domains/connect-domain-manual
//   https://help.shopify.com/en/manual/domains/domains-terminology
// - IPv6 2620:127:f000::/44: Shopify gives AAAA 2620:0127:f00f:5:: (same pages); the /44 is
//   Shopify's ARIN allocation SHOPIFY-V6-2 (https://rdap.arin.net/registry/ip/2620:127:f00f:5::).
// *.myshopify.com and custom domains with CNAME shops.myshopify.com resolve into these ranges too.
// Anything else is answered as not_shopify without a request to the host. Private, loopback,
// link-local, CGNAT and unique-local addresses are refused again by an explicit check.
export const DOH_URL = 'https://cloudflare-dns.com/dns-query';

export function parseIPv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.every((n) => n <= 255) ? o : null;
}

export function parseIPv6(s) {
  if (typeof s !== 'string' || !/^[0-9a-f:.]+$/i.test(s)) return null;
  const parts = s.split('::');
  if (parts.length > 2) return null;
  const side = (x) => (x === '' ? [] : x.split(':'));
  let head = side(parts[0]);
  let tail = parts.length === 2 ? side(parts[1]) : [];
  const toGroups = (arr) => {
    const out = [];
    for (const g of arr) {
      const v4 = g.includes('.') ? parseIPv4(g) : null;
      if (v4) out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      else if (/^[0-9a-f]{1,4}$/i.test(g)) out.push(parseInt(g, 16));
      else return null;
    }
    return out;
  };
  head = toGroups(head);
  tail = toGroups(tail);
  if (!head || !tail) return null;
  const fill = 8 - head.length - tail.length;
  if (parts.length === 1 ? fill !== 0 : fill < 1) return null;
  return [...head, ...Array(parts.length === 2 ? fill : 0).fill(0), ...tail];
}

export function isPrivateAddress(type, data) {
  if (type === 'A') {
    const o = parseIPv4(data);
    if (!o) return true;
    const [a, b] = o;
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const g = parseIPv6(data);
  if (!g) return true;
  const zeroHead = g.slice(0, 5).every((x) => x === 0);
  return (zeroHead && g[5] === 0 && g[6] === 0) || // :: and ::1
    (zeroHead && g[5] === 0xffff) || // IPv4-mapped
    (g[0] & 0xfe00) === 0xfc00 || // unique local fc00::/7
    (g[0] & 0xffc0) === 0xfe80 || // link-local fe80::/10
    (g[0] & 0xff00) === 0xff00; // multicast
}

export function isShopifyAddress(type, data) {
  if (isPrivateAddress(type, data)) return false;
  if (type === 'A') {
    const o = parseIPv4(data);
    return !!o && o[0] === 23 && o[1] === 227 && o[2] === 38;
  }
  const g = parseIPv6(data);
  return !!g && g[0] === 0x2620 && g[1] === 0x0127 && (g[2] & 0xfff0) === 0xf000;
}

async function resolve(host, type, fetchImpl) {
  const res = await fetchImpl(`${DOH_URL}?name=${encodeURIComponent(host)}&type=${type}`, {
    headers: { Accept: 'application/dns-json' },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!res.ok) return null;
  const d = await res.json();
  if (d.Status === 3) return [];
  if (d.Status !== 0) return null;
  const want = type === 'A' ? 1 : 28;
  return (d.Answer || []).filter((a) => a.type === want).map((a) => a.data);
}

/** 'shopify' when every address of the host is a Shopify address, 'other' when not, 'dns_error' when unknown. */
export async function shopifyHostCheck(host, fetchImpl = fetch) {
  let a, aaaa;
  try {
    [a, aaaa] = await Promise.all([resolve(host, 'A', fetchImpl), resolve(host, 'AAAA', fetchImpl)]);
  } catch {
    return 'dns_error';
  }
  if (a === null || aaaa === null) return 'dns_error';
  if (a.length + aaaa.length === 0) return 'dns_error';
  const ok = a.every((x) => isShopifyAddress('A', x)) && aaaa.every((x) => isShopifyAddress('AAAA', x));
  return ok ? 'shopify' : 'other';
}

/** Fetches https://<host>/ following at most MAX_REDIRECTS redirects, each to a Shopify host. */
export async function fetchStorefront(host, fetchImpl = fetch) {
  let url = `https://${host}/`;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const check = await shopifyHostCheck(new URL(url).hostname, fetchImpl);
    if (check === 'other') return { error: 'not_shopify', final_host: new URL(url).hostname };
    if (check !== 'shopify') return { error: 'unreachable' };
    const res = await fetchImpl(url, {
      redirect: 'manual',
      headers: { 'User-Agent': USER_AGENT, Accept: 'text/html' },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      if (res.body) await res.body.cancel().catch(() => {});
      if (!loc) return { error: 'unreachable' };
      const next = new URL(loc, url);
      if (next.protocol !== 'https:' || next.port || !publicHostname(next.hostname)) {
        return { error: 'unreachable' };
      }
      url = next.href;
      continue;
    }
    if (!res.ok) {
      if (res.body) await res.body.cancel().catch(() => {});
      return { error: 'unreachable', http_status: res.status };
    }
    return { html: await readUntilFound(res), final_host: new URL(url).hostname };
  }
  return { error: 'unreachable' };
}

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
}

function json(body, status, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...corsHeaders(),
      ...extra,
    },
  });
}

export async function handle(request, env, ctx, deps = {}) {
  const fetchImpl = deps.fetch || fetch;
  const cache = deps.cache === undefined ? globalThis.caches?.default : deps.cache;
  const url = new URL(request.url);

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }
  if (url.pathname !== '/check') return json({ status: 'not_found' }, 404);
  if (request.method !== 'GET') return json({ status: 'method_not_allowed' }, 405, { Allow: 'GET, OPTIONS' });
  if (request.headers.get('Origin') !== ALLOWED_ORIGIN) return json({ status: 'forbidden' }, 403);

  const store = normalizeStore(url.searchParams.get('store'));
  if (!store) return json({ status: 'invalid_store' }, 400);

  if (env && env.RATE_LIMITER) {
    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    const { success } = await env.RATE_LIMITER.limit({ key: ip });
    if (!success) return json({ status: 'rate_limited' }, 429, { 'Retry-After': '60' });
  }

  const cacheKey = new Request(`https://crewzo-check.cache/${encodeURIComponent(store)}`);
  if (cache) {
    const hit = await cache.match(cacheKey);
    if (hit) {
      const body = await hit.json();
      return json(body, 200, { 'X-Check-Cache': 'HIT' });
    }
  }

  let page;
  try {
    page = await fetchStorefront(store, fetchImpl);
  } catch {
    page = { error: 'unreachable' };
  }
  let body;
  if (page.error === 'not_shopify') body = { store, final_host: page.final_host, status: 'not_shopify', script_tags: [] };
  else if (page.error) body = { status: 'unreachable', store, script_tags: [] };
  else body = { store, final_host: page.final_host, ...classify(page.html) };
  body.checked_at = new Date().toISOString();

  if (cache && body.status !== 'unreachable') {
    const stored = new Response(JSON.stringify(body), {
      headers: { 'Content-Type': 'application/json', 'Cache-Control': `max-age=${CACHE_SECONDS}` },
    });
    const put = cache.put(cacheKey, stored);
    if (ctx && ctx.waitUntil) ctx.waitUntil(put);
    else await put;
  }
  return json(body, 200, { 'X-Check-Cache': 'MISS' });
}

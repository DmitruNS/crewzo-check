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

async function readUntilFound(response) {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let text = '';
  let bytes = 0;
  let lastScan = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    text += decoder.decode(value, { stream: true });
    if (text.length - lastScan > 65_536) {
      lastScan = text.length;
      if (ASYNC_LOAD.test(text)) break;
    }
    if (bytes >= MAX_BYTES) break;
  }
  await reader.cancel().catch(() => {});
  return text;
}

/** Fetches https://<host>/ following at most MAX_REDIRECTS redirects to public https hosts. */
export async function fetchStorefront(host, fetchImpl = fetch) {
  let url = `https://${host}/`;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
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
  const body = page.error
    ? { status: 'unreachable', store, script_tags: [] }
    : { store, final_host: page.final_host, ...classify(page.html) };
  body.checked_at = new Date().toISOString();

  if (cache && !page.error) {
    const stored = new Response(JSON.stringify(body), {
      headers: { 'Content-Type': 'application/json', 'Cache-Control': `max-age=${CACHE_SECONDS}` },
    });
    const put = cache.put(cacheKey, stored);
    if (ctx && ctx.waitUntil) ctx.waitUntil(put);
    else await put;
  }
  return json(body, 200, { 'X-Check-Cache': 'MISS' });
}

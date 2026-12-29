# crewzo-check

The Cloudflare Worker behind the store check on [crewzo.dev/scripttags/](https://crewzo.dev/scripttags/).

On March 1, 2027 Shopify stops injecting script tags into online store pages, and whatever a store still loads that way stops running that day. You type a store address on the page, and this Worker answers with the script tags that store's home page loads and the host of each one.

A browser can't read another site's HTML directly (CORS), so the page asks this Worker, and the Worker reads the store's public home page for it. The detection is the same as the store mode of [shopify-scripttag-check](https://github.com/DmitruNS/shopify-scripttag-check), ported to JavaScript.

## What it checks

It requests `https://<store>/`, the same HTML a visitor's browser gets, and reads the list of script URLs from the `asyncLoad` loader that Shopify puts on storefronts for script tags. No login, no API key, nothing is installed in the store.

The answer is one of:

- `ok` with `script_tags`: each entry has the `host`, the full `url`, and `via` when the script is served through `cdn.shopify.com/proxy/<id>/<host>/`, in which case `host` is the original host from the path. An empty list means the page loads no script tags.
- `password_protected`: the store answers with its password page, so it can't be checked from outside. The Worker says so instead of reporting the store clean.
- `not_shopify`: the host doesn't resolve to Shopify (see below), or the page doesn't look like a Shopify storefront. `final_host` is the host that failed, which can be a redirect target.
- `unreachable`: the store didn't answer with a page (no DNS answer, an error status, a timeout, or a redirect it won't follow).

```
GET /check?store=your-store.com
Origin: https://crewzo.dev

{"store":"your-store.com","final_host":"www.your-store.com","status":"ok",
 "script_tags":[{"host":"cdn.reviews-app.example","via":null,"url":"https://cdn.reviews-app.example/loader.js?shop=demo-store.myshopify.com"}],
 "checked_at":"2026-12-29T19:40:00.000Z"}
```

## Only Shopify hosts are requested

Before the first request and before every redirect the Worker resolves the host over DNS-over-HTTPS (`https://cloudflare-dns.com/dns-query`, both `A` and `AAAA`). The request goes out only when every address in the answer is a Shopify storefront address:

- IPv4 `23.227.38.0/24`. Shopify's page on [connecting a domain manually](https://help.shopify.com/en/manual/domains/add-a-domain/connecting-domains/connect-domain-manual) gives the `A` record `23.227.38.65` and says the last number can be different (its example is `23.227.38.32`); [Domains terminology](https://help.shopify.com/en/manual/domains/domains-terminology) lists `23.227.38.32`, `23.227.38.36` and `23.227.38.65` to `23.227.38.74`.
- IPv6 `2620:127:f000::/44`. The same page gives the `AAAA` record `2620:0127:f00f:5::`; the `/44` around it is Shopify's ARIN allocation `SHOPIFY-V6-2` ([RDAP](https://rdap.arin.net/registry/ip/2620:127:f00f:5::)).

`*.myshopify.com` and custom domains with `CNAME shops.myshopify.com` resolve into these ranges. Anything else, including names like `127.0.0.1.nip.io` or `localtest.me` that point at a private address, gets `not_shopify` and no request. Loopback, private, link-local, CGNAT (`100.64.0.0/10`), multicast, unique-local (`fc00::/7`) and IPv4-mapped addresses are also refused by a separate check, so a mistake in the ranges above can't open them.

A store that redirects to a host outside Shopify (for example a `www.` host served by another provider) is answered `not_shopify` with that host in `final_host`, and the host isn't requested.

The limit of this check: the Worker resolves the name, then `fetch()` resolves it again on its own. A name with a very short TTL could answer a Shopify address to the first lookup and a different one to the second (DNS rebinding). In that window one request can go to a host that isn't Shopify. The Worker never returns the page itself: the answer is a status, the host names and the script tag URLs found in the `asyncLoad` block.

## What it doesn't store

Nothing is written anywhere: no database, no logs of its own (Workers observability is off in `wrangler.jsonc`), no analytics. The only copy of an answer is Cloudflare's cache for that data center, for 10 minutes, so the same store asked twice in a row isn't fetched twice. Answers that failed (`unreachable`) are not cached.

## Limits

- A browser shows the answer only to pages on `https://crewzo.dev` (`Access-Control-Allow-Origin: https://crewzo.dev`). A request without that `Origin` header gets `403`. Any HTTP client can send that header, so the per-IP limit below is what protects the Worker from bulk use.
- About 10 checks per minute from one IP address; Cloudflare counts per location and the count is approximate, so a few more can pass. Above it the answer is `429` with `Retry-After: 60`.
- Only a public host name is accepted: no IP addresses in any spelling (`127.0.0.1`, `0x7f.1`, `2130706433`, `[::1]`), ports, user names, `localhost` or names under `local`, `internal`, `lan`, `home`, `test`, `invalid`, `example`, `onion`. The request always goes to `https://`.
- At most 3 redirects, each to a public host over `https` without a port that resolves to Shopify.
- The page is read until the script tag list is found and read, and never more than 2 MB. If the list is there but can't be read, the rest of the page is read too, so the answer is the same as for the whole page. Each request to the store times out after 10 seconds.

## What it can't tell you

It checks the home page you get from outside. A password-protected store can't be checked this way: enter the password in your browser and search the page source for `asyncLoad`. It lists script tags only: scripts an app already moved to an app embed block, or that someone pasted into the theme code, aren't in the list, and they don't stop on March 1. To check an app's source code for script tag calls, use the `code` mode of [shopify-scripttag-check](https://github.com/DmitruNS/shopify-scripttag-check).

## Run it locally

Node 22.19 or newer and [Wrangler](https://developers.cloudflare.com/workers/wrangler/):

```
npx wrangler dev
./probe.sh http://127.0.0.1:8787
```

`probe.sh` sends the same set of requests used to check a deployment: the CORS rules, the rejected host names, five live stores, the cache, the per-IP limit and, after a one-minute pause, the Shopify address check.

## Tests

```
node --test test/check.test.mjs
```

The tests run on every push. `test/fixtures/` holds the example pages from shopify-scripttag-check, so both tools are checked against the same input.

## Why script tags matter now

From [Shopify's changelog](https://shopify.dev/changelog/posts/online-store-script-tags-deprecation) (August 24, 2026): since October 1, 2026 apps can't create or update script tags, and on March 1, 2027 Shopify stops injecting them into storefronts. The replacement is an app embed block in a theme app extension, or a web pixel if the script only collects data. More in [What replaces a Shopify script tag](https://crewzo.dev/scripttags/app-embed-or-app-block/).

If you'd rather hand it off: a $49 audit lists every script tag and what to do about each, and moving one script tag to an app embed block is $299, with the $49 counted toward it. Details on [crewzo.dev/scripttags/](https://crewzo.dev/scripttags/).

## License

MIT

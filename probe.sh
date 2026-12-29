#!/bin/bash
# Usage: probe.sh <base url>   e.g. probe.sh http://127.0.0.1:8787
# Checks CORS, SSRF input rules, live stores, cache, the per-IP limit (about 10 per 60 s, approximate)
# and, after a 61 s pause for the limit, the Shopify address allowlist.
B=${1:?base url}
O='https://crewzo.dev'
row() { printf '%-44s %s\n' "$1" "$2"; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
body() { curl -s "$@"; }

echo "== CORS"
row "no Origin" "$(code "$B/check?store=allbirds.com")"
row "Origin https://evil.example" "$(code -H 'Origin: https://evil.example' "$B/check?store=allbirds.com")"
row "Origin http://crewzo.dev" "$(code -H 'Origin: http://crewzo.dev' "$B/check?store=allbirds.com")"
row "Origin https://crewzo.dev.evil.example" "$(code -H 'Origin: https://crewzo.dev.evil.example' "$B/check?store=allbirds.com")"
row "OPTIONS preflight" "$(code -X OPTIONS -H "Origin: $O" "$B/check")"
row "POST" "$(code -X POST -H "Origin: $O" "$B/check?store=allbirds.com")"
row "path /" "$(code -H "Origin: $O" "$B/")"
row "ACAO header" "$(curl -s -D - -o /dev/null -H "Origin: $O" "$B/check?store=" | grep -i '^access-control-allow-origin' | tr -d '\r')"

echo "== SSRF input (expect 400 invalid_store)"
for s in localhost 'http://localhost:8787' 127.0.0.1 10.0.0.1 169.254.169.254 '[::1]' 'store.com:8443' 'user:pw@store.com' 'ftp://store.com' printer.local metadata.google.internal 0x7f.1 2130706433 127.1 '[::ffff:7f00:1]' 'a..b.com' nodots 'javascript:alert(1)'; do
  row "$s" "$(code -H "Origin: $O" --get --data-urlencode "store=$s" "$B/check") $(body -H "Origin: $O" --get --data-urlencode "store=$s" "$B/check")"
done

echo "== Live stores (each uses one of the 10 per minute)"
for s in allbirds.com colourpop.com gymshark.com example.com nonexistent-store-zz9.com; do
  row "$s" "$(body -H "Origin: $O" --get --data-urlencode "store=$s" "$B/check" | python3 -I -c 'import json,sys;d=json.load(sys.stdin);print(d["status"],d.get("final_host",""),len(d.get("script_tags",[])),",".join(t["host"] for t in d.get("script_tags",[])))')"
done

echo "== Cache (same store again)"
row "allbirds.com, X-Check-Cache" "$(curl -s -D - -o /dev/null -H "Origin: $O" "$B/check?store=allbirds.com" | grep -i '^x-check-cache' | tr -d '\r')"
row "https://ALLBIRDS.com/x, X-Check-Cache" "$(curl -s -D - -o /dev/null -H "Origin: $O" --get --data-urlencode 'store=https://ALLBIRDS.com/x' "$B/check" | grep -i '^x-check-cache' | tr -d '\r')"

echo "== Limit (about 10 per 60 s per IP; 7 used above, so the 4th extra is the 11th. Cloudflare counts per location and the count is approximate, so a few more can pass: 429 on the 11th is not guaranteed)"
for i in 1 2 3 4; do
  row "extra request $i" "$(code -H "Origin: $O" "$B/check?store=allbirds.com")"
done

echo "== Allowlist (after 61 s, so the limit is fresh; expect not_shopify, then ok for the myshopify.com store)"
sleep 61
for s in 127.0.0.1.nip.io 169.254.169.254.nip.io 10.0.0.1.nip.io localtest.me www.gymshark.com weareallbirds.myshopify.com; do
  row "$s" "$(body -H "Origin: $O" --get --data-urlencode "store=$s" "$B/check" | python3 -I -c 'import json,sys;d=json.load(sys.stdin);print(d["status"],d.get("final_host",""),len(d.get("script_tags",[])))')"
done

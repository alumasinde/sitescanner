#!/usr/bin/env bash
# Smoke test against a running instance (default http://127.0.0.1:8080).
# Checks pages, security headers, CSRF refusal and SSRF rejection.
set -euo pipefail

BASE="${1:-http://127.0.0.1:8080}"
JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT

fail() { echo "FAIL: $1" >&2; exit 1; }

# Wait for the server to come up.
up=false
for _ in $(seq 1 30); do
  if curl -fsS -o /dev/null "$BASE/" 2>/dev/null; then
    up=true
    break
  fi
  sleep 1
done
$up || fail "server at $BASE did not respond after 30s"

HOME_HTML="$(mktemp)"
HEADERS="$(mktemp)"
trap 'rm -f "$JAR" "$HOME_HTML" "$HEADERS"' EXIT

code="$(curl -sS -c "$JAR" -D "$HEADERS" -o "$HOME_HTML" -w '%{http_code}' "$BASE/")"
[ "$code" = "200" ] || fail "GET / returned $code"

# The landing content must be server-rendered for crawlers.
grep -qi 'security' "$HOME_HTML" || fail "landing page lacks rendered content"
grep -qi 'application/ld+json' "$HOME_HTML" || fail "landing page lacks JSON-LD"

# Security headers the app sends on every response.
for h in 'x-content-type-options: nosniff' 'x-frame-options: DENY' 'content-security-policy:' 'referrer-policy:'; do
  grep -qi "^${h}" "$HEADERS" || fail "missing header: $h"
done
grep -qi '^x-powered-by:' "$HEADERS" && fail "X-Powered-By is still sent" || true

# Static discovery files.
code="$(curl -sS -o /tmp/sitemap.xml -w '%{http_code}' "$BASE/sitemap.xml")"
[ "$code" = "200" ] || fail "GET /sitemap.xml returned $code"
grep -qi '<urlset' /tmp/sitemap.xml || fail "sitemap.xml is not a urlset"
curl -fsS "$BASE/robots.txt" | grep -qi 'sitemap:' || fail "robots.txt lacks Sitemap line"

# Admin: unauthenticated visitors are redirected to the login page.
code="$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/admin")"
[ "$code" = "301" ] || [ "$code" = "302" ] || fail "GET /admin returned $code, expected a redirect"
code="$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/admin/login")"
[ "$code" = "200" ] || fail "GET /admin/login returned $code"

# Keyword tool page is server-rendered.
code="$(curl -sS -o /tmp/kwpage.html -w '%{http_code}' "$BASE/keywords")"
[ "$code" = "200" ] || fail "GET /keywords returned $code"
grep -qi 'keyword' /tmp/kwpage.html || fail "/keywords lacks rendered content"

# A /check/* landing page renders; an unknown slug 404s.
code="$(curl -sS -o /tmp/checkpage.html -w '%{http_code}' "$BASE/check/ssl")"
[ "$code" = "200" ] || fail "GET /check/ssl returned $code"
grep -qi 'SSL certificate checker' /tmp/checkpage.html || fail "/check/ssl lacks rendered content"
code="$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/check/no-such-check")"
[ "$code" = "404" ] || fail "GET /check/no-such-check returned $code, expected 404"

# Reports must not be indexed and a bad id is a 404.
code="$(curl -sS -o /dev/null -w '%{http_code}' "$BASE/r/notanid")"
[ "$code" = "404" ] || fail "GET /r/notanid returned $code"

# API: state-changing calls require the CSRF token.
code="$(curl -sS -b "$JAR" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/scans" -d 'url=example.com')"
[ "$code" = "419" ] || fail "POST /api/scans without CSRF returned $code, expected 419"

# Cross-site origins are refused.
code="$(curl -sS -b "$JAR" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/scans" -H 'Origin: https://evil.example.com' -d 'url=example.com')"
[ "$code" = "419" ] || fail "cross-origin POST returned $code, expected 419"

code="$(curl -sS -b "$JAR" -o /dev/null -w '%{http_code}' -X POST "$BASE/api/keywords" -H 'Content-Type: application/json' -d '{"url":"example.com"}')"
[ "$code" = "419" ] || fail "POST /api/keywords without CSRF returned $code, expected 419"

TOKEN="$(grep -oE '"csrf"[[:space:]]*:[[:space:]]*"[a-f0-9]{64}"' "$HOME_HTML" | head -1 | grep -oE '[a-f0-9]{64}')"
[ -n "$TOKEN" ] || fail "could not extract CSRF token from boot JSON"

# SSRF guard: IPs and non-public targets are rejected before any fetch.
for url in '127.0.0.1' '10.0.0.1' 'localhost' 'http://example.com:8080' 'ftp://example.com'; do
  body="$(curl -sS -b "$JAR" -w $'\n%{http_code}' -X POST "$BASE/api/scans" -H "X-CSRF-Token: $TOKEN" --data-urlencode "url=$url")"
  code="${body##*$'\n'}"
  [ "$code" = "422" ] || fail "target '$url' returned $code, expected 422. Body: ${body%$'\n'*}"
done

echo "Smoke test passed against $BASE"

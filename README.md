# AlbaTech SiteScanner

A free website security and health checker. It runs on **PHP + MySQL on shared hosting** with no workers, no Node build and no framework.

Enter a domain and the tool checks:

- **HTTPS & certificate**: expiry, trust, hostname, chain, key size, SHA-1, TLS 1.0/1.1/1.3, and www coverage
- **Security headers**: HSTS, CSP, clickjacking, nosniff, Referrer-Policy, Permissions-Policy, COOP, CORS
- **Cookies**: Secure, HttpOnly, SameSite, prefixes
- **Redirects**: HTTP→HTTPS, downgrades, chain length, off-domain redirects
- **Page content**: mixed content, insecure forms, scripts without SRI, outdated jQuery
- **DNS & email**: SPF, DMARC, DKIM, DNSSEC, CAA, name-server redundancy, dangling CNAME, MTA-STS
- **Information leaks**: server and PHP versions, PHP/SQL errors on the page, default or parked pages, directory listing, security.txt
- **SEO & sharing**: title, description, viewport, noindex, robots.txt, sitemap, Open Graph (WhatsApp previews), canonical, alt text, www consistency, soft 404s, and click-to-call/WhatsApp links
- **Speed**: TTFB, compression, HTTP/2, HTML weight, and file count

Every issue comes with **why it matters** and **how to fix it**. The fixes include copy-paste snippets for `.htaccess`, cPanel, Nginx and Cloudflare. The report is scored A+ to F. Each report gets a shareable link (`/r/{id}`), can be saved as a PDF, and has a "Get a free quote" form that captures leads.

## Keyword tool (`/keywords`)

Enter a page and the tool extracts the keywords it targets, checks where the site ranks for the top 10, compares the pages that outrank it, and reports indexing blockers (noindex, robots.txt, non-200 status) and sitemap size.

- **Search results source**: set `BRAVE_SEARCH_API_KEY` for an official API. Without a key it reads Bing / DuckDuckGo result pages, which throttle busy server IPs, so results can come back empty. Google is not supported: its Custom Search JSON API is closed to new customers and is switched off on 1 January 2027.
- **Abuse limits**: `RATE_LIMIT_KEYWORDS_PER_HOUR` per visitor, `RATE_LIMIT_KEYWORDS_GLOBAL_PER_HOUR` for the whole site, the opt-out blocklist, and Turnstile when it is configured.
- Results are cached per domain for 30 minutes in `storage/cache/keywords/`; the daily cleanup cron removes old files.

## Stack

| Layer | Choice |
|---|---|
| Backend | PHP 8.2+, Composer (`twig/twig`, `vlucas/phpdotenv`), with a small custom router |
| Database | MySQL 5.7+ / MariaDB 10.3+ |
| Frontend | Single-page app in plain ES modules (`public/assets/app.js`) with a History API router and no page reloads. Twig renders the shell plus SEO/social meta tags. |
| Admin | Twig server-rendered pages at `/admin`: leads, recent scans, opt-out list |

## How a scan works without background workers

Shared hosting cannot run queues, so **the browser drives the scan**:

```
POST /api/scans                       → validate domain, rate-limit, create scan + 4 steps
POST /api/scans/{id}/collect/dns      ┐
POST /api/scans/{id}/collect/tls      │ fired in parallel by the browser; each step is
POST /api/scans/{id}/collect/http     │ claimed atomically in MySQL so it runs exactly once
POST /api/scans/{id}/collect/extras   ┘ (each fits well inside a 30–60 s PHP limit)
POST /api/scans/{id}/finalize         → rules → findings → score → report JSON saved
GET  /api/scans/{id}                  → status / report (finalises stale scans automatically)
```

Collectors only **gather facts**. `RuleEngine` is pure code with no network access that turns those facts into findings. To change the scoring or wording, edit `Rules/Catalog.php`, `Rules/RuleEngine.php` or `Scorer.php`.

## Security of the scanner itself

The tool fetches URLs that users choose, so it treats every target as hostile:

- **SSRF protection**: all hostnames are resolved by us via DNS-over-HTTPS. Every IP must be public (private, loopback, link-local, CGNAT, metadata and IPv6 special ranges are blocked), and cURL is **pinned** to that IP with `CURLOPT_RESOLVE`, so DNS rebinding does not work. Redirects are followed manually with the same checks on each hop. Only http/https on ports 80/443 are allowed, and no proxy is used.
- Response bodies are capped *after* decompression, which stops gzip bombs.
- The scanner is passive: it does not probe for `.env` or `.git` and does not brute-force anything. Only well-known public files are requested.
- Rate limits apply per IP and globally, and results for the same domain are cached for 10 minutes. There is an opt-out blocklist and optional Cloudflare Turnstile.
- Scanned content is inserted into the page as text only, never as HTML.
- The app sends a strict CSP, HSTS, nosniff, `frame-ancestors 'none'` and COOP. Sessions use HttpOnly, SameSite=Lax and Secure cookies, and every API call needs a CSRF token plus a same-origin check.

## Install on cPanel (shared hosting)

1. **Create the subdomain**, e.g. `scan.albatechsolutions.co.ke`, and set its **document root to `sitescanner/public`**. If your host does not let you change it, the root `.htaccess` forwards requests to `public/` and blocks the private folders.
2. **Upload** the project. Without SSH, run `composer install --no-dev -o` on your PC and upload the `vendor/` folder too.
3. **Database**: in cPanel → MySQL Databases, create a database and user. Tables are created by migrations (step 6).
4. **Config**: copy `.env.example` to `.env` and fill in the DB details, `APP_URL`, and `APP_KEY` (64 random hex characters):
   ```
   php -r "echo bin2hex(random_bytes(32));"
   ```
5. **Admin password**: run `php bin/hash-password.php` and paste the output into `ADMIN_PASSWORD_HASH`.
6. **Migrations**: run `php bin/migrate.php` in cPanel Terminal. No SSH? Log in to `/admin` and click **Run migrations**.
7. **SSL**: run AutoSSL for the subdomain. `public/.htaccess` forces HTTPS.
8. **Cron** (optional, daily) cleans up rate-limit rows and old scans:
   ```
   php /home/USER/sitescanner/bin/cleanup.php
   ```
9. **PHP version**: 8.2 or newer, with the `curl`, `openssl`, `pdo_mysql`, `mbstring` and `dom` extensions. `intl` is optional and only needed for international domain names.

Then test from SSH or cPanel Terminal:

```
php bin/scan.php albatechsolutions.co.ke
```

This runs a full scan in the terminal without touching the database, which is useful for confirming that your host allows outbound HTTPS and port 443 connections.

## Database migrations

Files live in `database/migrations/NNNN_name.php`. Each one returns a class with `up()` and `down()`. Applied migrations are recorded in the `migrations` table, so running `migrate` again only runs new files.

```
php bin/migrate.php                  # run pending (creates the DB from .env if missing)
php bin/migrate.php status
php bin/migrate.php rollback         # undo the last batch
php bin/migrate.php rollback 2       # undo the last 2 migrations
php bin/migrate.php reset            # undo everything
php bin/migrate.php refresh          # reset + migrate (wipes data)
php bin/migrate.php make add_notes_to_leads   # creates the next NNNN_ file
```

`reset` and `refresh` refuse to run when `APP_DEBUG=false` unless you add `--force`.

MySQL cannot roll back schema changes inside a transaction, so write migrations that are safe to re-run: use `CREATE TABLE IF NOT EXISTS`, `DROP TABLE IF EXISTS`, and the `hasColumn()` / `hasIndex()` helpers before an `ALTER`.

## Local development (XAMPP on Windows)

The site runs locally at **https://scan.albatechsolutions.co.ke**. Plain http redirects to https.

- The Apache vhosts (ports 80 and 443) are in `C:\xampp\apache\conf\extra\httpd-vhosts.conf`, between `# BEGIN sitescanner` and `# END sitescanner`.
- The certificate is signed by a local dev CA in `C:\xampp\apache\conf\ssl.local\`.

Run once from PowerShell. It asks for Administrator rights, adds the hosts entry, trusts the CA, restarts Apache and runs migrations:

```
powershell -ExecutionPolicy Bypass -File C:\projects\sitescanner\bin\setup-local.ps1
```

While the hosts entry exists, **this PC cannot reach the real live site** at that address. To remove the entry:

```
powershell -ExecutionPolicy Bypass -File C:\projects\sitescanner\bin\setup-local.ps1 -Remove
```

Quick alternative without Apache:

```
php -S 127.0.0.1:8080 -t public public/index.php
```

Note: the SSRF guard blocks private IPs, so you cannot scan sites hosted on your own machine. That is intended.

## Project layout

```
public/            index.php, .htaccess, assets/app.js, assets/app.css
src/App.php        routes
src/Http/          Request, Response, Router, Security (CSRF, headers, sessions)
src/Controllers/   Page, Scan (API), Lead, Admin
src/Scanner/
  Target.php       input validation / normalisation
  Net/             Doh (DNS-over-HTTPS), HttpClient (SSRF-safe, parallel), IpPolicy, Domain
  Collectors/      Dns, Tls, Http (+ PageAnalyzer, TechDetector), Extras
  Rules/           Catalog (all text & fixes), RuleEngine (pure rules)
  Scorer.php       weighted score, caps, grade
  ReportBuilder.php
  ScanService.php  create / collect / finalize orchestration
  ScanRepository.php
templates/         Twig: app shell, error page, admin
database/migrations/   0001_… 0005_… (up/down)
src/Database/      Migration base class, Migrator
bin/               migrate.php, scan.php (CLI), cleanup.php (cron), hash-password.php, setup-local.ps1
```

## Scoring

Each category starts at 100 and loses points per issue: critical −60, high −30, medium −15, low −5, info 0. The penalty is multiplied by confidence (1.0 confirmed, 0.7 likely, 0.3 possible). The overall score is a weighted average of the categories that were checked:

TLS 20 · headers 15 · DNS/email 15 · redirects 10 · content 10 · cookies 5 · info 5 · SEO 10 · speed 10.

Caps for security problems:
- An expired, untrusted or wrong-name certificate caps the score at 20.
- A confirmed critical issue caps it at 40.
- Any high issue caps it at 69.

An A+ requires a score of 95 or more and no medium-or-worse issues.

The scoring version is stored on every report, so you can change the rules later without affecting old reports.

## Ideas for later

- Domain verification (DNS TXT), which would unlock safe exposure checks (`/.git/HEAD`, `/.env`, backups) for owners only
- Weekly re-scan emails, the basis of a paid monitoring plan
- A Go worker on a VPS for scheduled monitoring, reusing the same rules and report format


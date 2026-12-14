<?php

declare(strict_types=1);

namespace SiteScanner\Support;

/**
 * Catalog of /check/{slug} landing pages: one focused page per thing people
 * search for. tool=scan pages send the visitor into the security scanner;
 * tool=keywords pages open the keyword tool. Copy lives here so the page, its
 * meta tags and its JSON-LD can never drift apart.
 */
final class CheckPages
{
    /**
     * @return array<string,array{tool:string,title:string,h1:string,desc:string,intro:string,bullets:list<string>,related:list<string>}>
     */
    public static function all(): array
    {
        return [
            // ------------------------------------------------- Scanner tools
            'ssl' => [
                'tool' => 'scan',
                'title' => 'Free SSL Certificate Checker — Expiry, Chain & TLS',
                'h1' => 'SSL certificate checker',
                'desc' => 'Check any website\'s SSL certificate for free: expiry date, chain of trust, hostname match, key strength and supported TLS versions. Instant results, no sign-up.',
                'intro' => 'Enter a domain and we read its certificate the way a browser does: is it valid, when does it expire, is the chain complete and does it actually cover this hostname. Expired or misconfigured certificates are the fastest way to lose visitors, since browsers show a full-page warning before anyone reaches your site.',
                'bullets' => [
                    'Expiry date and days remaining',
                    'Chain of trust and missing intermediates',
                    'Hostname and SAN coverage',
                    'Key size and signature algorithm',
                    'TLS 1.0 to 1.3 support, including deprecated versions',
                    'HTTP to HTTPS redirect behaviour',
                ],
                'related' => ['tls', 'security-headers', 'redirect'],
            ],
            'security-headers' => [
                'tool' => 'scan',
                'title' => 'Security Headers Checker — Test Your HTTP Headers',
                'h1' => 'Security headers checker',
                'desc' => 'Test your site\'s HTTP security headers free: CSP, HSTS, X-Frame-Options and more. Get a grade plus copy-paste fixes for Apache, Nginx and Cloudflare.',
                'intro' => 'Security headers are one-line instructions that tell browsers how to protect your visitors. Most sites set none at all. Enter a domain and we check the eleven headers that matter, show you exactly which are missing and give you the config lines to paste into cPanel, Nginx or Cloudflare.',
                'bullets' => [
                    'Content-Security-Policy and unsafe directives',
                    'Strict-Transport-Security (HSTS) strength',
                    'Clickjacking protection: X-Frame-Options and frame-ancestors',
                    'X-Content-Type-Options: nosniff',
                    'Referrer-Policy and Permissions-Policy',
                    'Version banners that leak your server software',
                ],
                'related' => ['csp', 'hsts', 'cookies'],
            ],
            'dmarc' => [
                'tool' => 'scan',
                'title' => 'DMARC Checker — Test Your DMARC Record Free',
                'h1' => 'DMARC checker',
                'desc' => 'Check your domain\'s DMARC record: policy, coverage, reporting addresses and common setup mistakes. Stop scammers sending email as you. Free instant test.',
                'intro' => 'DMARC tells receiving mail servers what to do when someone forges email from your domain. Without it, scammers can send invoices and password resets "from" your address and nothing stops them. We read and decode your _dmarc record so you can see exactly how protected your domain really is.',
                'bullets' => [
                    'Whether a DMARC record exists at all',
                    'Policy strength: none vs quarantine vs reject',
                    'Subdomain policy coverage',
                    'Percentage of mail the policy applies to',
                    'Aggregate (rua) and forensic (ruf) reporting addresses',
                    'Conflicts with your SPF setup',
                ],
                'related' => ['spf', 'dkim', 'security-headers'],
            ],
            'spf' => [
                'tool' => 'scan',
                'title' => 'SPF Record Checker — Validate Your SPF Free',
                'h1' => 'SPF record checker',
                'desc' => 'Validate your domain\'s SPF record: is it present, does it end in -all, does it exceed the 10-lookup limit, and are there duplicate records. Free check.',
                'intro' => 'SPF lists which servers may send email for your domain. A missing or broken record is why newsletters land in spam and why your invoices get flagged. We fetch and read your TXT records and check the mistakes that break real-world delivery.',
                'bullets' => [
                    'Whether an SPF record exists',
                    'Ending mechanism: -all vs ~all vs none',
                    'The 10 DNS-lookup limit senders often break',
                    'Duplicate SPF records, which void both',
                    'Includes for Google Workspace, Microsoft 365 and common senders',
                ],
                'related' => ['dmarc', 'dkim', 'redirect'],
            ],
            'dkim' => [
                'tool' => 'scan',
                'title' => 'DKIM Checker — Test DKIM Selectors Free',
                'h1' => 'DKIM checker',
                'desc' => 'Check whether your domain publishes DKIM keys. We probe the selectors Google Workspace, Microsoft 365 and common mailers actually use. Free instant test.',
                'intro' => 'DKIM signs outgoing mail so receivers can prove it really came from you. The catch: each sender uses a different selector, so there is no single record to look up. We probe the selectors that Google Workspace, Microsoft 365 and the common mail services use and report which ones your domain answers for.',
                'bullets' => [
                    'Selectors used by Google Workspace and Microsoft 365',
                    'Common third-party mailer selectors',
                    'Whether any DKIM key is published at all',
                    'Combined with SPF and DMARC for full email protection',
                ],
                'related' => ['dmarc', 'spf', 'security-headers'],
            ],
            'csp' => [
                'tool' => 'scan',
                'title' => 'CSP Checker — Test Content-Security-Policy',
                'h1' => 'Content-Security-Policy checker',
                'desc' => 'Test your Content-Security-Policy: is it present, does it allow unsafe-inline or wildcards, and does it actually block XSS. Free CSP analysis with fix examples.',
                'intro' => 'A Content-Security-Policy is the strongest defence you can add against injected scripts — and the easiest to get wrong. A policy with unsafe-inline or a wildcard source looks installed but protects almost nothing. We parse your header and tell you whether it would actually stop an XSS attack.',
                'bullets' => [
                    'Whether a policy exists on your homepage',
                    'unsafe-inline and unsafe-eval that void XSS protection',
                    'Wildcard sources that allow any domain',
                    'frame-ancestors clickjacking coverage',
                    'A working starter policy you can adapt',
                ],
                'related' => ['security-headers', 'hsts', 'cookies'],
            ],
            'hsts' => [
                'tool' => 'scan',
                'title' => 'HSTS Checker — Test Strict-Transport-Security',
                'h1' => 'HSTS checker',
                'desc' => 'Check your Strict-Transport-Security header: max-age, includeSubDomains and preload readiness, plus whether HTTP actually redirects to HTTPS. Free test.',
                'intro' => 'HSTS tells browsers to refuse plain-HTTP connections to your site ever again, closing the window where a user types your name without https:// and gets intercepted. We check that the header exists, that its max-age is long enough to matter, and that the HTTP version really redirects.',
                'bullets' => [
                    'Whether the HSTS header is sent at all',
                    'max-age: long enough to matter, or token seconds',
                    'includeSubDomains coverage',
                    'HTTP to HTTPS redirect on first visit',
                    'preload readiness for the browser lists',
                ],
                'related' => ['ssl', 'redirect', 'security-headers'],
            ],
            'robots-txt' => [
                'tool' => 'scan',
                'title' => 'Robots.txt Checker & Tester Free',
                'h1' => 'Robots.txt checker',
                'desc' => 'Check any site\'s robots.txt: does it exist, does it accidentally block Google, does it declare a sitemap, and does it block AI crawlers. Free instant check.',
                'intro' => 'A single wrong line in robots.txt can remove your whole site from Google — it happens more often than you would think. We fetch the file the same way Googlebot does and report whether anything important is disallowed, whether your sitemap is declared, and which AI crawlers you are blocking.',
                'bullets' => [
                    'Whether robots.txt exists and parses',
                    'Rules that block your homepage or key paths',
                    'Sitemap declarations',
                    'Which AI crawlers (GPTBot, ClaudeBot, PerplexityBot) are blocked',
                    'Wildcard and per-bot rule handling, including Allow overrides',
                ],
                'related' => ['sitemap', 'indexing-checker', 'ssl'],
            ],
            'sitemap' => [
                'tool' => 'scan',
                'title' => 'XML Sitemap Checker — Validate Sitemaps Free',
                'h1' => 'Sitemap checker',
                'desc' => 'Check whether your site has a valid XML sitemap: where it lives, how many URLs it lists and whether robots.txt points crawlers to it. Free instant check.',
                'intro' => 'A sitemap is the fastest way to tell search engines about every page on your site — but only if it exists, parses and can be found. We check the standard location, follow sitemap indexes, count the URLs inside and confirm robots.txt points crawlers to it.',
                'bullets' => [
                    'Whether a sitemap exists at /sitemap.xml',
                    'Valid XML and recognised format',
                    'URL count, including inside sitemap indexes',
                    'Whether robots.txt declares it',
                    'lastmod freshness signals',
                ],
                'related' => ['robots-txt', 'indexing-checker', 'security-headers'],
            ],
            'cookies' => [
                'tool' => 'scan',
                'title' => 'Cookie Security Checker — Secure, HttpOnly, SameSite',
                'h1' => 'Cookie security checker',
                'desc' => 'Test the flags on every cookie your homepage sets: Secure, HttpOnly and SameSite. Find session cookies attackers can steal. Free instant check.',
                'intro' => 'Cookies carry your users\' sessions, so a single missing flag can let an attacker ride along. We read every Set-Cookie header your homepage sends and check each one against the three flags that matter: Secure, HttpOnly and SameSite.',
                'bullets' => [
                    'Secure: cookie never sent over plain HTTP',
                    'HttpOnly: JavaScript cannot steal the session',
                    'SameSite: cross-site request forgery protection',
                    'Which cookies are third-party or tracking',
                    'Plain-language fix for each flag that is missing',
                ],
                'related' => ['security-headers', 'csp', 'ssl'],
            ],
            'redirect' => [
                'tool' => 'scan',
                'title' => 'Redirect Checker — HTTP to HTTPS & Chains',
                'h1' => 'Redirect checker',
                'desc' => 'Check your redirects: does HTTP go to HTTPS, do www and apex agree, and how many hops do visitors burn before landing. Free instant redirect test.',
                'intro' => 'Every extra redirect costs speed and splits your search rankings across URLs. We follow the full chain from both the apex and www versions of your domain and report where each one lands, how many hops it takes, and whether HTTP visitors are forced onto HTTPS.',
                'bullets' => [
                    'HTTP to HTTPS redirect on both apex and www',
                    'A single canonical host, not two competing versions',
                    'Chain length and wasted hops',
                    '301 vs 302: permanent vs temporary signals',
                    'HSTS as the faster alternative to redirects',
                ],
                'related' => ['hsts', 'ssl', 'security-headers'],
            ],
            'tls' => [
                'tool' => 'scan',
                'title' => 'TLS Version Checker — Test TLS 1.0–1.3 Support',
                'h1' => 'TLS version checker',
                'desc' => 'Check which TLS versions your server accepts: deprecated TLS 1.0/1.1, current TLS 1.2 and modern TLS 1.3. Free instant test with fix instructions.',
                'intro' => 'Old TLS versions are not just old — browsers, payment processors and security audits now treat TLS 1.0 and 1.1 as failures. We negotiate each version the way a client would and report exactly which ones your server still accepts, and which modern ones it is missing.',
                'bullets' => [
                    'TLS 1.0 and 1.1: deprecated, should be off',
                    'TLS 1.2: the current minimum baseline',
                    'TLS 1.3: faster handshakes, best protection',
                    'Whether disabling old versions breaks your visitors',
                    'How to fix it in cPanel, Apache or Cloudflare',
                ],
                'related' => ['ssl', 'hsts', 'security-headers'],
            ],
            // ------------------------------------------------ Keyword-tool pages
            'keyword-rank-checker' => [
                'tool' => 'keywords',
                'title' => 'Free Keyword Rank Checker — See Where You Rank',
                'h1' => 'Keyword rank checker',
                'desc' => 'Enter your website and see which keywords it targets and where it ranks for each one in live search results. Free keyword position checker, no sign-up.',
                'intro' => 'You cannot improve what you have not measured. Enter your domain and we read the page to find the keywords it actually targets, then check live search results for each one and report your position — or show you clearly when you are not in the top results.',
                'bullets' => [
                    'The keywords your title, headings and content target',
                    'Your position in the live results for each one',
                    'Which of your pages ranks, not just your domain',
                    'The full top results so you see who outranks you',
                    'Free, unlimited by domain, no account needed',
                ],
                'related' => ['competitor-keywords', 'indexing-checker', 'keyword-extractor'],
            ],
            'competitor-keywords' => [
                'tool' => 'keywords',
                'title' => 'Competitor Keyword Tool — Find Their Keywords Free',
                'h1' => 'Competitor keyword tool',
                'desc' => 'See which keywords the sites outranking you target that yours does not. Free competitor keyword analysis — find the gaps in your content plan.',
                'intro' => 'The sites ranking above you are a roadmap: the phrases on their pages are the ones Google already rewards in your market. We fetch the pages outranking you for your own keywords, extract what they target, and list the phrases your page never mentions.',
                'bullets' => [
                    'Keywords on competitors\' pages that yours lacks',
                    'Which competitor uses each phrase and their best rank',
                    'Who consistently outranks you across keywords',
                    'Ready-made topics for your next content update',
                    'Platforms like Wikipedia and Canva filtered out, real rivals only',
                ],
                'related' => ['keyword-rank-checker', 'keyword-extractor', 'indexing-checker'],
            ],
            'indexing-checker' => [
                'tool' => 'keywords',
                'title' => 'Website Indexing Checker — Can Google Index You?',
                'h1' => 'Website indexing checker',
                'desc' => 'Check if search engines can index your site: noindex meta, robots.txt blocks, canonical, sitemap and how many of your pages appear in a site: search. Free.',
                'intro' => 'A site Google cannot index does not exist. This check answers the only question that matters first: can search engines actually read and list your pages? We check the four things that silently block indexing, count the URLs in your sitemap, and run a site: search to see what is already listed.',
                'bullets' => [
                    'noindex in your meta tag or X-Robots-Tag header',
                    'robots.txt rules blocking the page',
                    'Canonical pointing somewhere unexpected',
                    'Sitemap found and URL count',
                    'Pages visible in a live site: search',
                ],
                'related' => ['robots-txt', 'sitemap', 'keyword-rank-checker'],
            ],
            'keyword-extractor' => [
                'tool' => 'keywords',
                'title' => 'Keyword Extractor from URL — Get a Page\'s Keywords',
                'h1' => 'Keyword extractor',
                'desc' => 'Paste any URL and extract the keywords its title, meta description, headings and content target. Free keyword extraction weighted by prominence.',
                'intro' => 'Want to know what a page is optimised for without reading it? This tool extracts the phrases any URL targets, weighted by where they appear — title and headings count most because that is what search engines weight too. Works on your own pages and anyone else\'s.',
                'bullets' => [
                    'Phrases extracted from title, meta, headings and body',
                    'Multi-word phrases scored above single words',
                    'Where each keyword appears on the page',
                    'Use it on competitors\' pages too',
                    'Pairs with the rank checker to verify targeting works',
                ],
                'related' => ['keyword-rank-checker', 'competitor-keywords', 'indexing-checker'],
            ],
        ];
    }

    /** @return array{tool:string,title:string,h1:string,desc:string,intro:string,bullets:list<string>,related:list<string>}|null */
    public static function get(string $slug): ?array
    {
        return self::all()[$slug] ?? null;
    }

    /** @return list<string> All check URLs for sitemap + IndexNow. */
    public static function paths(): array
    {
        return array_map(static fn (string $slug): string => '/check/' . $slug, array_keys(self::all()));
    }
}

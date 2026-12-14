<?php

declare(strict_types=1);

namespace SiteScanner\Controllers;

use SiteScanner\Http\NotFound;
use SiteScanner\Http\Request;
use SiteScanner\Http\Response;
use SiteScanner\Http\Security;
use SiteScanner\Scanner\ScanService;
use SiteScanner\Support\CheckPages;
use SiteScanner\Support\Config;
use SiteScanner\Support\IndexNow;
use SiteScanner\Support\Ulid;
use SiteScanner\Support\View;

/**
 * Serves the single-page app shell. Report pages get server-side meta tags
 * (for WhatsApp / social link previews) and the report embedded as JSON,
 * so a shared link renders instantly without an extra request.
 */
final class PageController
{
    /** @return array{features:list<array{string,string,string}>,checks:list<array{string,string}>,faq:list<array{string,string}>} */
    private static function landingContent(): array
    {
        return [
            'features' => [
                ['lock', 'SSL & HTTPS', 'Certificate validity, expiry, chain, old TLS versions and HTTP → HTTPS redirects.'],
                ['shield', 'Security headers', 'HSTS, Content-Security-Policy, clickjacking and cookie protection, with copy-paste .htaccess fixes.'],
                ['mail', 'Email spoofing', 'SPF, DMARC and DKIM checks, so scammers cannot send fake invoices as you.'],
                ['globe', 'SEO & sharing', 'Titles, meta descriptions, mobile viewport, sitemap, noindex mistakes and WhatsApp link previews.'],
                ['gauge', 'Speed basics', 'Server response time (TTFB), compression, HTTP/2 and page weight.'],
                ['wrench', 'Plain-language fixes', 'Every issue explains why it matters and exactly how to fix it on cPanel, Nginx or Cloudflare.'],
            ],
            'checks' => [
                ['SSL certificate', 'Trust, expiry date, hostname match, chain completeness, key strength and TLS 1.0–1.3 support.', '/check/ssl'],
                ['Security headers', 'HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy and CORS.', '/check/security-headers'],
                ['Cookies', 'Secure, HttpOnly and SameSite flags on every cookie the homepage sets.', '/check/cookies'],
                ['Email protection', 'SPF, DMARC, DKIM, MTA-STS and TLS-RPT, so attackers cannot spoof your address.', '/check/dmarc'],
                ['SEO & sharing', 'Title, meta description, H1, canonical, sitemap, robots.txt, Open Graph and structured data.', '/check/sitemap'],
                ['Speed', 'Time to first byte, gzip/brotli compression, HTTP/2 and total page weight.', '/check/redirect'],
                ['Content safety', 'Mixed content, insecure forms, scripts without integrity checks and outdated jQuery.', '/check/csp'],
                ['Information leaks', 'Server and PHP version banners, error pages, directory listing and default pages.', '/check/security-headers'],
            ],
            'faq' => [
                ['Is the website security check really free?', 'Yes. There is no sign-up, no card and no limit on which public website you check. Results for the same domain are cached for 10 minutes to keep the tool fast for everyone.'],
                ['What does the scan check?', 'Your SSL certificate and HTTPS setup, security headers, cookies, email anti-spoofing records (SPF, DMARC, DKIM), SEO basics like your title and sitemap, and speed basics like compression and HTTP/2. A scan sends roughly 15 requests and finishes in about 15 seconds.'],
                ['Will scanning affect my website?', 'No. The scanner is passive: it loads your homepage and a few public files (robots.txt, sitemap.xml, security.txt), the same files Google requests every day. It never logs in, submits forms or probes for hidden files.'],
                ['Does it work for .co.ke and other Kenyan domains?', 'Yes. It checks any public domain worldwide, including .co.ke, .ke, .com, .africa and internationalised names. The fix instructions cover cPanel and Cloudflare, which most Kenyan hosts use.'],
                ['What do the grades mean?', 'Every report scores 0–100 and maps to a grade from A+ to F. A+ means no significant problems. Serious issues cap the score, so an expired certificate cannot be averaged away by passing smaller checks.'],
                ['Can you fix the issues for me?', 'Yes. Every issue comes with step-by-step instructions for cPanel, Nginx or Cloudflare. If you would rather have it done for you, AlbaTech Solutions can fix them — use the "Get a free quote" button on your report.'],
            ],
        ];
    }

    public function home(Request $request): Response
    {
        $landing = self::landingContent();
        $description = 'Free website security check and SEO scan: SSL certificate, security headers, SPF/DMARC email protection, speed and mobile checks. Instant A+ to F grade with step-by-step fixes. No sign-up.';
        return $this->shell($request, [
            'title' => 'Free Website Security & SEO Checker — ' . Config::str('APP_NAME', 'AlbaTech SiteScanner'),
            'description' => $description,
            'landing' => $landing,
            'jsonld' => self::landingJsonLd($landing, $description),
        ]);
    }

    public function about(Request $request): Response
    {
        return $this->shell($request, [
            'title' => 'How the website security checker works — ' . Config::str('APP_NAME', 'AlbaTech SiteScanner'),
            'description' => 'What the free website security and SEO check tests, how the A+ to F scoring works, and how site owners can opt out.',
            'about' => true,
        ]);
    }

    public function keywords(Request $request): Response
    {
        return $this->shell($request, [
            'title' => 'Free Keyword Rank Checker & Competitor Keyword Tool — ' . Config::str('APP_NAME', 'AlbaTech SiteScanner'),
            'description' => 'Find the keywords your website targets, see where you rank in search results, compare your keywords against competitors and check your indexing and crawl status. Free, no sign-up.',
            'keywords' => true,
        ]);
    }

    /** Focused landing pages: /check/ssl, /check/dmarc, ... one per search term. */
    public function check(Request $request): Response
    {
        $slug = strtolower((string) ($request->params['slug'] ?? ''));
        $page = CheckPages::get($slug);
        if ($page === null) {
            throw new NotFound();
        }
        $related = [];
        foreach ($page['related'] as $rel) {
            $p = CheckPages::get($rel);
            if ($p !== null) {
                $related[] = $p + ['slug' => $rel];
            }
        }
        $base = rtrim(Config::str('APP_URL'), '/');
        $jsonld = (string) json_encode([
            '@context' => 'https://schema.org',
            '@type' => 'BreadcrumbList',
            'itemListElement' => [
                ['@type' => 'ListItem', 'position' => 1, 'name' => 'Home', 'item' => $base . '/'],
                ['@type' => 'ListItem', 'position' => 2, 'name' => 'Free checks', 'item' => $base . '/'],
                ['@type' => 'ListItem', 'position' => 3, 'name' => $page['h1']],
            ],
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $html = View::render('check.twig', [
            'check' => $page,
            'slug' => $slug,
            'related' => $related,
            'jsonld' => $jsonld,
        ]);
        return Response::html($html, 200, ['Cache-Control' => 'public, max-age=3600']);
    }

    /** Serves the IndexNow verification key file at /{key}.txt. */
    public function indexNowKey(Request $request): Response
    {
        $key = IndexNow::key();
        $given = (string) ($request->params['key'] ?? '');
        if ($key === '' || !hash_equals($key, $given)) {
            throw new NotFound();
        }
        return new Response($key, 200, ['Content-Type' => 'text/plain; charset=utf-8', 'Cache-Control' => 'no-store']);
    }

    public function sitemap(): Response
    {
        $base = rtrim(Config::str('APP_URL', ''), '/');
        // Content templates drive the rendered pages; their newest mtime is an
        // honest lastmod for every URL.
        $mtimes = array_filter(array_map(
            fn (string $f) => @filemtime(Config::root('templates/' . $f)) ?: 0,
            ['partials/landing.twig', 'partials/keywords.twig', 'partials/about.twig', 'app.twig']
        ));
        $lastmod = gmdate('Y-m-d', $mtimes !== [] ? max($mtimes) : time());
        $pages = ['/' => 'weekly', '/keywords' => 'weekly', '/about' => 'monthly'];
        foreach (CheckPages::paths() as $p) {
            $pages[$p] = 'monthly';
        }
        $urls = [];
        foreach ($pages as $path => $freq) {
            $urls[] = '  <url><loc>' . htmlspecialchars($base . $path, ENT_XML1) . "</loc><lastmod>$lastmod</lastmod><changefreq>$freq</changefreq></url>";
        }
        $xml = '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
            . '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' . "\n"
            . implode("\n", $urls) . "\n</urlset>\n";
        return new Response($xml, 200, ['Content-Type' => 'application/xml; charset=utf-8', 'Cache-Control' => 'public, max-age=3600']);
    }

    public function report(Request $request): Response
    {
        $id = strtoupper($request->params['id'] ?? '');
        if (!Ulid::isValid($id)) {
            throw new NotFound();
        }
        $scan = (new ScanService())->get($id);
        if ($scan === null) {
            throw new NotFound();
        }
        $report = $scan['report'];
        $title = $report !== null
            ? sprintf('%s scored %s (%d/100) — %s', $scan['host'], $report['grade'], $report['score'], Config::str('APP_NAME', 'AlbaTech SiteScanner'))
            : 'Scanning ' . $scan['host'] . '…';
        return $this->shell($request, [
            'title' => $title,
            'description' => $report['summary'] ?? 'Website security and health report for ' . $scan['host'],
            'scan' => $scan,
            'noindex' => true,
        ]);
    }

    /**
     * Structured data for the landing page: the app itself plus the FAQ that is
     * rendered on it (Google requires FAQPage markup to match visible content).
     * @param array<string,mixed> $landing
     */
    private static function landingJsonLd(array $landing, string $description): string
    {
        $base = rtrim(Config::str('APP_URL', ''), '/');
        $graph = [
            [
                '@type' => 'WebApplication',
                'name' => Config::str('APP_NAME', 'AlbaTech SiteScanner'),
                'url' => $base !== '' ? $base . '/' : '/',
                'applicationCategory' => 'SecurityApplication',
                'operatingSystem' => 'Any',
                'offers' => ['@type' => 'Offer', 'price' => '0', 'priceCurrency' => 'KES'],
                'description' => $description,
                'provider' => [
                    '@type' => 'Organization',
                    'name' => Config::str('COMPANY_NAME', 'AlbaTech Solutions'),
                    'url' => Config::str('COMPANY_URL', 'https://albatechsolutions.co.ke'),
                ],
            ],
            [
                '@type' => 'FAQPage',
                'mainEntity' => array_map(static fn (array $f): array => [
                    '@type' => 'Question',
                    'name' => $f[0],
                    'acceptedAnswer' => ['@type' => 'Answer', 'text' => $f[1]],
                ], $landing['faq']),
            ],
        ];
        return (string) json_encode(['@context' => 'https://schema.org', '@graph' => $graph], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP);
    }

    /** @param array<string,mixed> $page */
    private function shell(Request $request, array $page): Response
    {
        $boot = [
            'csrf' => Security::csrfToken($request),
            'scan' => $page['scan'] ?? null,
            'landing' => $page['landing'] ?? self::landingContent(),
            'turnstileSiteKey' => Config::str('TURNSTILE_SITE_KEY') ?: null,
            'company' => [
                'name' => Config::str('COMPANY_NAME', 'AlbaTech Solutions'),
                'url' => Config::str('COMPANY_URL', 'https://albatechsolutions.co.ke'),
                'email' => Config::str('CONTACT_EMAIL'),
                'whatsapp' => Config::str('CONTACT_WHATSAPP'),
            ],
            'appName' => Config::str('APP_NAME', 'AlbaTech SiteScanner'),
        ];
        unset($page['scan']);
        $json = json_encode($boot, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        $html = View::render('app.twig', [
            'page' => $page + ['path' => $request->path],
            'boot_json' => $json,
        ]);
        $headers = ['Cache-Control' => 'no-store'];
        if (!empty($page['noindex'])) {
            $headers['X-Robots-Tag'] = 'noindex';
        }
        return Response::html($html, 200, $headers);
    }
}

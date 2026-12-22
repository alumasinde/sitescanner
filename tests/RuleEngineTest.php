<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Rules\RuleEngine;

/**
 * Feeds crafted collector observations into the rule engine (no network)
 * and asserts the findings. The cleanObs() fixture should produce zero
 * failures; each test mutates one fact and checks the expected rule fires.
 */
final class RuleEngineTest extends TestCase
{
    /** @return array<string,array{status:string,severity:?string}> */
    private static function evaluate(array $obs): array
    {
        $out = [];
        foreach ((new RuleEngine())->evaluate($obs) as $f) {
            $out[$f['id']] = ['status' => $f['status'], 'severity' => $f['severity'], 'evidence' => $f['evidence']];
        }
        return $out;
    }

    /** @return array<string,array<string,mixed>> */
    private static function cleanObs(): array
    {
        $httpsHop = [
            'url' => 'https://example.co.ke/', 'status' => 200, 'http_version' => '2',
            'ip' => '93.184.216.34', 'bytes' => 12_000, 'truncated' => false,
            'time' => ['ttfb' => 300, 'total' => 500], 'error' => null,
            'headers' => [
                'strict-transport-security' => ['max-age=63072000; includeSubDomains'],
                'content-security-policy' => ["default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'self'"],
                'x-content-type-options' => ['nosniff'],
                'referrer-policy' => ['strict-origin-when-cross-origin'],
                'permissions-policy' => ['camera=(), microphone=()'],
                'cross-origin-opener-policy' => ['same-origin'],
                'server' => ['nginx'],
                'content-type' => ['text/html; charset=utf-8'],
                'content-encoding' => ['br'],
            ],
        ];
        $httpHop = [
            'url' => 'http://example.co.ke/', 'status' => 301, 'http_version' => '1.1',
            'ip' => '93.184.216.34', 'bytes' => 0, 'truncated' => false,
            'time' => ['ttfb' => 50, 'total' => 60], 'error' => null,
            'headers' => ['location' => ['https://example.co.ke/'], 'server' => ['nginx']],
        ];

        $page = [
            'parse_ok' => true, 'bytes' => 12_000,
            'title' => 'Welcome to Example', 'title_length' => 18,
            'meta_description' => str_repeat('a', 120), 'meta_description_length' => 120,
            'viewport' => 'width=device-width, initial-scale=1', 'lang' => 'en',
            'canonical' => 'https://example.co.ke/', 'robots_meta' => null,
            'h1_count' => 1, 'h1' => 'Welcome',
            'og' => ['title' => 'x', 'image' => 'y', 'description' => 'z'],
            'twitter_card' => 'summary', 'favicon' => true, 'json_ld' => 1,
            'images' => 2, 'images_missing_alt' => 0,
            'scripts_external' => 4, 'scripts_inline' => 1, 'stylesheets' => 2,
            'script_origins' => [], 'third_party_no_sri' => [], 'third_party_scripts' => 0,
            'mixed_active' => [], 'mixed_passive' => [], 'insecure_forms' => [], 'forms' => 0,
            'links' => ['tel' => 1, 'whatsapp' => 1, 'mailto' => 0, 'social' => []],
            'generator' => 'WordPress', 'error_signatures' => [], 'default_page' => null,
            'directory_listing' => false, 'word_count' => 300, 'charset' => 'utf-8',
            'inputs_unlabeled' => [], 'links_unlabeled' => [],
            'main_landmark' => true, 'skip_link' => false,
        ];

        return [
            'tls' => [
                'reachable' => true, 'error' => null,
                'protocol' => 'TLSv1.3', 'cipher' => 'TLS_AES_256_GCM_SHA384',
                'days_left' => 200, 'hostname_match' => true, 'trusted' => true,
                'verify_reason' => 'ok', 'chain_length' => 2,
                'protocols' => ['TLS 1.0' => false, 'TLS 1.1' => false, 'TLS 1.2' => true, 'TLS 1.3' => true],
                'sha1_in_chain' => [],
                'variant' => 'www.example.co.ke', 'variant_covered' => true,
                'leaf' => [
                    'valid_to' => time() + 200 * 86400, 'cn' => 'example.co.ke',
                    'sans' => ['example.co.ke', 'www.example.co.ke'],
                    'issuer' => "CN=R3,O=Let's Encrypt", 'issuer_cn' => 'R3', 'issuer_org' => "Let's Encrypt",
                    'key_type' => 'RSA', 'key_bits' => 2048, 'sig_alg' => 'sha256WithRSAEncryption',
                ],
            ],
            'http' => [
                'https' => ['hops' => [$httpsHop], 'final_url' => 'https://example.co.ke/', 'final_status' => 200, 'error' => null],
                'http' => ['hops' => [$httpHop, $httpsHop], 'final_url' => 'https://example.co.ke/', 'final_status' => 200, 'error' => null],
                'variant' => ['hops' => [$httpsHop], 'final_url' => 'https://example.co.ke/', 'final_status' => 200, 'error' => null, 'host' => 'www.example.co.ke'],
                'page_source' => 'https', 'final' => $httpsHop,
                'cookies' => [], 'page' => $page, 'tech' => [],
            ],
            'extras' => [
                'security_txt' => true,
                'robots' => ['found' => true, 'blocks_all' => false, 'sitemaps' => ['https://example.co.ke/sitemap.xml'], 'lines' => 6, 'blocked_bots' => [], 'status' => 200],
                'sitemap' => ['url' => 'https://example.co.ke/sitemap.xml', 'from_robots' => ['https://example.co.ke/sitemap.xml']],
                'soft_404' => false, 'status_404' => 404, 'llms_txt' => true,
                'cors' => ['reflects' => false, 'credentials' => false, 'wildcard' => false],
                'cors_null' => ['reflects' => false, 'credentials' => false],
            ],
            'dns' => [
                'host' => 'example.co.ke', 'apex' => 'example.co.ke', 'status' => 0,
                'ns' => ['ns1.example.net', 'ns2.example.net'],
                'ns_ips' => [['203.0.113.10', '8.8.8.8'], ['198.51.100.20', '1.1.1.1']],
                'cname_chain' => [], 'mx' => ['mail.example.co.ke'],
                'spf' => ['v=spf1 include:_spf.example.net -all'],
                'dmarc' => ['v=DMARC1; p=reject; rua=mailto:dmarc@example.co.ke'],
                'caa' => ['0 issue "letsencrypt.org"'],
                'dnssec' => ['resolver_supports' => true, 'ds' => true, 'ad' => true, 'servfail' => false],
                'dkim_selectors_found' => ['google'], 'dkim_selectors_checked' => ['google', 'default'],
                'mta_sts' => ['v=STSv1; id=1'],
            ],
        ];
    }

    public function testCleanSiteProducesNoFailures(): void
    {
        $f = self::evaluate(self::cleanObs());
        $failed = array_keys(array_filter($f, static fn ($x) => $x['status'] === 'fail'));
        self::assertSame([], $failed, 'Clean fixture should pass every check');
        self::assertGreaterThan(50, count($f));
    }

    // ------------------------------------------------------------- TLS

    public function testExpiredCertificate(): void
    {
        $obs = self::cleanObs();
        $obs['tls']['days_left'] = -5;
        self::assertSame('fail', self::evaluate($obs)['TLS-003']['status']);
    }

    public function testSelfSignedCertificate(): void
    {
        $obs = self::cleanObs();
        $obs['tls']['trusted'] = false;
        $obs['tls']['verify_reason'] = 'self_signed';
        self::assertSame('fail', self::evaluate($obs)['TLS-002']['status']);
    }

    public function testCertificateExpiringSoon(): void
    {
        $obs = self::cleanObs();
        $obs['tls']['days_left'] = 10;
        self::assertSame('high', self::evaluate($obs)['TLS-004']['severity']);
        $obs['tls']['days_left'] = 25;
        self::assertSame('low', self::evaluate($obs)['TLS-004']['severity']);
    }

    public function testLegacyTlsVersions(): void
    {
        $obs = self::cleanObs();
        $obs['tls']['protocols']['TLS 1.0'] = true;
        self::assertSame('fail', self::evaluate($obs)['TLS-006']['status']);
        $obs = self::cleanObs();
        $obs['tls']['protocols']['TLS 1.3'] = false;
        self::assertSame('fail', self::evaluate($obs)['TLS-007']['status']);
    }

    public function testWeakKeyAndHostnameMismatch(): void
    {
        $obs = self::cleanObs();
        $obs['tls']['leaf']['key_bits'] = 1024;
        self::assertSame('fail', self::evaluate($obs)['TLS-008']['status']);
        $obs = self::cleanObs();
        $obs['tls']['hostname_match'] = false;
        self::assertSame('fail', self::evaluate($obs)['TLS-005']['status']);
    }

    // ------------------------------------------------------------- Headers

    public function testMissingHsts(): void
    {
        $obs = self::cleanObs();
        unset($obs['http']['final']['headers']['strict-transport-security']);
        $f = self::evaluate($obs);
        self::assertSame('fail', $f['HDR-HSTS-001']['status']);
        self::assertArrayNotHasKey('HDR-HSTS-002', $f);
    }

    public function testWeakHsts(): void
    {
        $obs = self::cleanObs();
        $obs['http']['final']['headers']['strict-transport-security'] = ['max-age=300'];
        $f = self::evaluate($obs);
        self::assertSame('fail', $f['HDR-HSTS-002']['status']);
        self::assertSame('fail', $f['HDR-HSTS-003']['status']);
    }

    public function testMissingAndWeakCsp(): void
    {
        $obs = self::cleanObs();
        unset($obs['http']['final']['headers']['content-security-policy']);
        self::assertSame('fail', self::evaluate($obs)['HDR-CSP-001']['status']);

        $obs = self::cleanObs();
        $obs['http']['final']['headers'] += ['content-security-policy-report-only' => ["default-src 'none'"]];
        unset($obs['http']['final']['headers']['content-security-policy']);
        self::assertSame('fail', self::evaluate($obs)['HDR-CSP-004']['status']);

        $obs = self::cleanObs();
        $obs['http']['final']['headers']['content-security-policy'] = ["script-src 'unsafe-inline' *"];
        $f = self::evaluate($obs);
        self::assertSame('fail', $f['HDR-CSP-002']['status']);
        self::assertSame('fail', $f['HDR-CSP-003']['status']);
    }

    public function testHeaderChecksSkippedForHttpOnlySite(): void
    {
        $obs = self::cleanObs();
        $obs['http']['page_source'] = 'http';
        $f = self::evaluate($obs);
        self::assertArrayNotHasKey('HDR-HSTS-001', $f);
        self::assertArrayNotHasKey('CK-001', $f);
    }

    // ------------------------------------------------------------- Cookies

    public function testInsecureSessionCookie(): void
    {
        $obs = self::cleanObs();
        $obs['http']['cookies'] = [[
            'name' => 'PHPSESSID', 'secure' => false, 'httponly' => true,
            'samesite' => 'Lax', 'domain' => null, 'path' => '/',
        ]];
        $f = self::evaluate($obs);
        self::assertSame('fail', $f['CK-001']['status']);
        self::assertSame('high', $f['CK-001']['severity']);
    }

    public function testHostPrefixCookieWithoutSecure(): void
    {
        $obs = self::cleanObs();
        $obs['http']['cookies'] = [[
            'name' => '__Host-csrf', 'secure' => false, 'httponly' => true,
            'samesite' => 'Lax', 'domain' => null, 'path' => '/',
        ]];
        self::assertSame('fail', self::evaluate($obs)['CK-004']['status']);
    }

    public function testNoCookiesStillEvaluatesCategory(): void
    {
        // A site that sets no cookies should show Cookies as checked, not "Not checked".
        $f = self::evaluate(self::cleanObs());
        self::assertSame('pass', $f['CK-000']['status']);
    }

    // ------------------------------------------------------------- SEO

    public function testMetaDescriptionLength(): void
    {
        $obs = self::cleanObs();
        $obs['http']['page']['meta_description_length'] = 50;
        self::assertSame('fail', self::evaluate($obs)['SEO-020']['status']);

        $obs['http']['page']['meta_description_length'] = 200;
        self::assertSame('fail', self::evaluate($obs)['SEO-020']['status']);

        $obs = self::cleanObs();
        $obs['http']['page']['meta_description_length'] = 0;
        $f = self::evaluate($obs);
        self::assertArrayNotHasKey('SEO-020', $f, 'SEO-020 must be skipped when no description');
    }

    public function testAiCrawlersBlocked(): void
    {
        $obs = self::cleanObs();
        $obs['extras']['robots']['blocked_bots'] = ['gptbot', 'claudebot', 'somecustombot'];
        $f = self::evaluate($obs);
        self::assertSame('fail', $f['SEO-021']['status']);
        self::assertStringContainsString('gptbot', (string) $f['SEO-021']['evidence']);
        self::assertStringContainsString('claudebot', (string) $f['SEO-021']['evidence']);
        self::assertStringNotContainsString('somecustombot', (string) $f['SEO-021']['evidence']);
    }

    public function testAiCheckIgnoresNonAiBots(): void
    {
        $obs = self::cleanObs();
        $obs['extras']['robots']['blocked_bots'] = ['bingbot', 'somecustombot'];
        self::assertSame('pass', self::evaluate($obs)['SEO-021']['status']);
    }

    public function testRobotsBlocksAll(): void
    {
        $obs = self::cleanObs();
        $obs['extras']['robots']['blocks_all'] = true;
        self::assertSame('fail', self::evaluate($obs)['SEO-008']['status']);
    }

    public function testMissingLlmsTxt(): void
    {
        $obs = self::cleanObs();
        $obs['extras']['llms_txt'] = false;
        self::assertSame('fail', self::evaluate($obs)['SEO-022']['status']);
    }

    // ------------------------------------------------------------- Accessibility

    public function testViewportBlockingZoom(): void
    {
        $obs = self::cleanObs();
        $obs['http']['page']['viewport'] = 'width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no';
        self::assertSame('fail', self::evaluate($obs)['ACC-001']['status']);

        $obs = self::cleanObs();
        $obs['http']['page']['viewport'] = 'width=device-width, maximum-scale=1.5';
        self::assertSame('fail', self::evaluate($obs)['ACC-001']['status']);
    }

    public function testUnlabeledInputsAndLinks(): void
    {
        $obs = self::cleanObs();
        $obs['http']['page']['inputs_unlabeled'] = ['email', 'phone'];
        $obs['http']['page']['links_unlabeled'] = ['https://example.co.ke/icon'];
        $f = self::evaluate($obs);
        self::assertSame('fail', $f['ACC-002']['status']);
        self::assertSame('fail', $f['ACC-003']['status']);
    }

    public function testNoMainLandmarkOrSkipLink(): void
    {
        $obs = self::cleanObs();
        $obs['http']['page']['main_landmark'] = false;
        self::assertSame('fail', self::evaluate($obs)['ACC-004']['status']);

        $obs['http']['page']['skip_link'] = true;
        self::assertSame('pass', self::evaluate($obs)['ACC-004']['status']);
    }

    public function testMissingTitleAndNoindex(): void
    {
        $obs = self::cleanObs();
        $obs['http']['page']['title'] = null;
        self::assertSame('fail', self::evaluate($obs)['SEO-001']['status']);

        $obs = self::cleanObs();
        $obs['http']['page']['robots_meta'] = 'noindex, nofollow';
        self::assertSame('fail', self::evaluate($obs)['SEO-007']['status']);
    }

    // ------------------------------------------------------------- DNS & email

    public function testDnssecUnsigned(): void
    {
        $obs = self::cleanObs();
        $obs['dns']['dnssec'] = ['resolver_supports' => true, 'ds' => false, 'ad' => false, 'servfail' => false];
        self::assertSame('fail', self::evaluate($obs)['DNS-001']['status']);
    }

    public function testDmarcNoneAndMissing(): void
    {
        $obs = self::cleanObs();
        $obs['dns']['dmarc'] = ['v=DMARC1; p=none'];
        $f = self::evaluate($obs);
        self::assertSame('fail', $f['MAIL-DMARC-002']['status']);
        self::assertSame('fail', $f['MAIL-DMARC-003']['status']);

        $obs['dns']['dmarc'] = [];
        self::assertSame('medium', self::evaluate($obs)['MAIL-DMARC-001']['severity']);
    }

    public function testSpfPermissive(): void
    {
        $obs = self::cleanObs();
        $obs['dns']['spf'] = ['v=spf1 +all'];
        self::assertSame('high', self::evaluate($obs)['MAIL-SPF-002']['severity']);
    }

    public function testCorsReflectsCredentials(): void
    {
        $obs = self::cleanObs();
        $obs['extras']['cors'] = ['reflects' => true, 'credentials' => true, 'wildcard' => false];
        self::assertSame('fail', self::evaluate($obs)['CORS-001']['status']);
    }

    public function testServerHeaderVersionLeak(): void
    {
        $obs = self::cleanObs();
        $obs['http']['final']['headers']['server'] = ['Apache/2.4.58 (Ubuntu)'];
        $f = self::evaluate($obs);
        self::assertSame('fail', $f['INFO-001']['status']);
    }
}

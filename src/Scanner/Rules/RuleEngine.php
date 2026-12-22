<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Rules;

use SiteScanner\Scanner\Collectors\ExtrasCollector;
use SiteScanner\Scanner\Collectors\PageAnalyzer;
use SiteScanner\Scanner\Net\Domain;

/**
 * Pure functions: observations in, findings out. No network access here,
 * so rules can be re-run on stored observations after a scoring change.
 */
final class RuleEngine
{
    /** @var list<array<string,mixed>> */
    private array $out = [];

    private const SESSION_COOKIE = '/(?:sess|sid|token|auth|login|phpsessid|jsessionid|laravel_session|connect\.sid|asp\.net_sessionid|wordpress_logged_in|ci_session|remember)/i';

    /** Crawlers used by AI search and assistants (ChatGPT, Claude, Perplexity, Gemini…). */
    private const AI_BOTS = ['gptbot', 'chatgpt-user', 'oai-searchbot', 'claudebot', 'claude-web', 'claude-searchbot', 'claude-user', 'anthropic-ai', 'perplexitybot', 'perplexity-user', 'google-extended', 'ccbot', 'bytespider', 'amazonbot', 'meta-externalagent', 'meta-externalfetcher', 'meta-webindexer', 'applebot', 'applebot-extended', 'omgili', 'diffbot', 'cohere-ai'];

    /**
     * @param array<string,array<string,mixed>|null> $obs keyed by collector name (null = collector failed)
     * @return list<array<string,mixed>>
     */
    public function evaluate(array $obs): array
    {
        $this->out = [];
        $tls = $obs['tls'] ?? null;
        $http = $obs['http'] ?? null;
        $dns = $obs['dns'] ?? null;
        $extras = $obs['extras'] ?? null;

        if ($tls !== null) {
            $this->tls($tls);
        }
        if ($http !== null) {
            $this->redirects($http);
            $httpsFinal = $http['page_source'] === 'https' ? $http['final'] : null;
            if ($httpsFinal !== null) {
                $this->headers($httpsFinal['headers']);
                $this->cookies($http['cookies']);
            }
            if ($http['final'] !== null) {
                $this->info($http);
                $this->content($http);
                $this->seo($http, $extras);
                $this->performance($http);
                $this->accessibility($http);
            }
        }
        if ($extras !== null) {
            $this->extras($extras);
        }
        if ($dns !== null) {
            $this->dns($dns);
        }
        return $this->out;
    }

    // ------------------------------------------------------------------ helpers

    /** @param string|list<string>|null $evidence */
    private function fail(string $id, string|array|null $evidence = null, ?string $severity = null, string $confidence = 'confirmed', ?string $detail = null): void
    {
        $this->out[] = ['id' => $id, 'status' => 'fail', 'severity' => $severity, 'confidence' => $confidence, 'evidence' => $evidence, 'detail' => $detail];
    }

    /** @param string|list<string>|null $evidence */
    private function pass(string $id, string|array|null $evidence = null): void
    {
        $this->out[] = ['id' => $id, 'status' => 'pass', 'severity' => null, 'confidence' => 'confirmed', 'evidence' => $evidence, 'detail' => null];
    }

    private function check(bool $failed, string $id, string|array|null $failEvidence = null, string|array|null $passEvidence = null, ?string $severity = null, string $confidence = 'confirmed'): void
    {
        $failed ? $this->fail($id, $failEvidence, $severity, $confidence) : $this->pass($id, $passEvidence);
    }

    /** @param array<string,list<string>> $headers */
    private static function h(array $headers, string $name): ?string
    {
        $v = $headers[$name] ?? null;
        return $v === null ? null : implode(', ', $v);
    }

    // ------------------------------------------------------------------ TLS

    /** @param array<string,mixed> $t */
    private function tls(array $t): void
    {
        if (!$t['reachable']) {
            $this->fail('TLS-001', $t['error'] ?? 'No TLS connection on port 443');
            return;
        }
        $this->pass('TLS-001', ($t['protocol'] ?? 'TLS') . ' · ' . ($t['cipher'] ?? ''));
        $leaf = $t['leaf'];
        $reason = $t['verify_reason'];

        $expiry = $leaf['valid_to'] !== null ? gmdate('j M Y', (int) $leaf['valid_to']) : 'unknown';
        if ($t['days_left'] !== null && $t['days_left'] < 0) {
            $this->fail('TLS-003', 'Expired on ' . $expiry . ' (' . abs((int) $t['days_left']) . ' days ago)');
        } else {
            $this->pass('TLS-003', 'Valid until ' . $expiry);
            $days = (int) $t['days_left'];
            if ($t['days_left'] !== null && $days < 14) {
                $this->fail('TLS-004', "Expires {$expiry} — {$days} days left", 'high');
            } elseif ($t['days_left'] !== null && $days < 30) {
                $this->fail('TLS-004', "Expires {$expiry} — {$days} days left", 'low');
            } else {
                $this->pass('TLS-004', "{$days} days left");
            }
        }

        $names = $leaf['sans'] !== [] ? implode(', ', array_slice($leaf['sans'], 0, 8)) : ('CN=' . ($leaf['cn'] ?? '?'));
        $this->check(!$t['hostname_match'], 'TLS-005', 'Certificate is for: ' . $names, 'Covers: ' . $names);

        if (!$t['trusted'] && in_array($reason, ['self_signed', 'untrusted'], true)) {
            $this->fail('TLS-002', $reason === 'self_signed' ? 'Self-signed certificate' : 'Issuer: ' . ($leaf['issuer_cn'] ?? $leaf['issuer']));
        } elseif ($t['trusted']) {
            $this->pass('TLS-002', 'Issued by ' . ($leaf['issuer_org'] ?? $leaf['issuer_cn'] ?? 'a trusted CA'));
        }

        if ($reason === 'incomplete_chain') {
            $this->fail('TLS-010', 'Server sent ' . $t['chain_length'] . ' certificate(s); intermediate missing', null, 'likely');
        } elseif ($t['trusted']) {
            $this->pass('TLS-010', $t['chain_length'] . ' certificates in chain');
        }

        $p = $t['protocols'];
        $legacy = array_keys(array_filter(['TLS 1.0' => $p['TLS 1.0'] ?? null, 'TLS 1.1' => $p['TLS 1.1'] ?? null], static fn ($v) => $v === true));
        $this->check($legacy !== [], 'TLS-006', 'Accepted: ' . implode(', ', $legacy), 'Only modern versions accepted');
        if (array_key_exists('TLS 1.3', $p) && $p['TLS 1.3'] !== null) {
            $this->check($p['TLS 1.3'] === false, 'TLS-007', 'Highest version: ' . ($p['TLS 1.2'] ? 'TLS 1.2' : 'unknown'), 'TLS 1.3 accepted');
        }

        if ($leaf['key_bits'] !== null) {
            $weak = ($leaf['key_type'] === 'RSA' && $leaf['key_bits'] < 2048) || ($leaf['key_type'] === 'EC' && $leaf['key_bits'] < 256);
            $this->check($weak, 'TLS-008', $leaf['key_type'] . ' ' . $leaf['key_bits'] . ' bits', $leaf['key_type'] . ' ' . $leaf['key_bits'] . ' bits');
        }
        $leafSha1 = stripos((string) $leaf['sig_alg'], 'sha1') !== false;
        $sha1 = $t['sha1_in_chain'];
        if ($leafSha1 && !in_array($leaf['cn'], $sha1, true)) {
            $sha1[] = (string) $leaf['cn'];
        }
        $this->check($sha1 !== [], 'TLS-009', 'SHA-1 signed: ' . implode(', ', $sha1), (string) $leaf['sig_alg']);

        if ($t['variant'] !== null && $t['variant_covered'] === false && $t['hostname_match']) {
            $this->fail('TLS-012', $t['variant'] . ' is not on the certificate');
        } elseif ($t['variant'] !== null && $t['variant_covered']) {
            $this->pass('TLS-012', $t['variant'] . ' is covered');
        }
    }

    // ------------------------------------------------------------------ Redirects

    /** @param array<string,mixed> $http */
    private function redirects(array $http): void
    {
        $chain = $http['http'];
        $hops = $chain['hops'];
        if ($hops === []) {
            return;
        }
        $urls = array_map(static fn ($h) => $h['url'], $hops);
        $finalUrl = $chain['final_url'];
        $pretty = implode(' → ', array_map(static fn ($h) => $h['status'] . ' ' . $h['url'], $hops));

        $endsHttps = $finalUrl !== null && str_starts_with(strtolower($finalUrl), 'https://');
        if ($chain['error'] !== null && !$endsHttps) {
            // HTTP itself failed. If HTTPS works this is harmless; otherwise TLS-001 covers it.
            if ($http['https']['final_url'] === null) {
                return;
            }
            $this->fail('RD-001', 'http:// failed: ' . $chain['error'], 'low');
            return;
        }
        $this->check(!$endsHttps, 'RD-001', $pretty, $pretty);

        if ($endsHttps && count($hops) >= 2) {
            $firstHost = strtolower((string) parse_url($urls[0], PHP_URL_HOST));
            $secondUrl = $urls[1];
            $secondHost = strtolower((string) parse_url($secondUrl, PHP_URL_HOST));
            $this->check(
                str_starts_with($secondUrl, 'http://') || $secondHost !== $firstHost,
                'RD-002',
                $urls[0] . ' → ' . $secondUrl,
                $urls[0] . ' → ' . $secondUrl
            );
        }
        $redirects = count($hops) - 1;
        $this->check($redirects > 3, 'RD-003', $redirects . ' redirects', $redirects . ' redirect' . ($redirects === 1 ? '' : 's'));

        // Downgrade anywhere in the HTTPS chain.
        $sawHttps = false;
        $downgrade = null;
        foreach (array_merge($http['https']['hops'], $hops) as $h) {
            $isHttps = str_starts_with(strtolower($h['url']), 'https://');
            if ($sawHttps && !$isHttps) {
                $downgrade = $h['url'];
            }
            $sawHttps = $sawHttps || $isHttps;
            if (!isset($h['headers']['location'])) {
                $sawHttps = false;
            }
        }
        $this->check($downgrade !== null, 'RD-005', 'Redirected to ' . $downgrade, null);

        $startHost = strtolower((string) parse_url($http['https']['hops'][0]['url'] ?? $urls[0], PHP_URL_HOST));
        $endUrl = $http['https']['final_url'] ?? $finalUrl;
        $endHost = strtolower((string) parse_url((string) $endUrl, PHP_URL_HOST));
        if ($endHost !== '') {
            $this->check(!Domain::sameSite($startHost, $endHost), 'RD-004', 'Ends on ' . $endHost, null);
        }
    }

    // ------------------------------------------------------------------ Headers

    /** @param array<string,list<string>> $headers */
    private function headers(array $headers): void
    {
        $hsts = self::h($headers, 'strict-transport-security');
        if ($hsts === null) {
            $this->fail('HDR-HSTS-001');
        } else {
            $this->pass('HDR-HSTS-001', $hsts);
            $maxAge = preg_match('/max-age\s*=\s*"?(\d+)/i', $hsts, $m) ? (int) $m[1] : 0;
            $this->check($maxAge < 15552000, 'HDR-HSTS-002', 'max-age=' . $maxAge . ' (' . round($maxAge / 86400) . ' days)', 'max-age=' . $maxAge);
            $this->check(stripos($hsts, 'includesubdomains') === false, 'HDR-HSTS-003', $hsts, $hsts);
        }

        $csp = self::h($headers, 'content-security-policy');
        $cspRo = self::h($headers, 'content-security-policy-report-only');
        if ($csp === null && $cspRo !== null) {
            $this->fail('HDR-CSP-004', mb_substr($cspRo, 0, 300));
        } elseif ($csp === null) {
            $this->fail('HDR-CSP-001');
        } else {
            $this->pass('HDR-CSP-001', mb_substr($csp, 0, 300));
            $directives = self::parseCsp($csp);
            $script = $directives['script-src'] ?? $directives['default-src'] ?? null;
            if ($script !== null) {
                $hasNonce = (bool) preg_grep("/^'(?:nonce|sha256|sha384|sha512)-/i", $script);
                $strictDynamic = in_array("'strict-dynamic'", $script, true);
                $unsafeInline = in_array("'unsafe-inline'", $script, true) && !$hasNonce && !$strictDynamic;
                $this->check($unsafeInline, 'HDR-CSP-002', 'script-src ' . implode(' ', $script), null);
                $wild = array_values(array_filter($script, static fn ($s) => in_array(strtolower($s), ['*', 'http:', 'https:', 'data:'], true)));
                $this->check($wild !== [] && !$strictDynamic, 'HDR-CSP-003', 'script-src allows ' . implode(' ', $wild), null);
            } else {
                $this->fail('HDR-CSP-003', 'No script-src or default-src directive', 'low');
            }
        }

        $xfo = self::h($headers, 'x-frame-options');
        $fa = $csp !== null ? (self::parseCsp($csp)['frame-ancestors'] ?? null) : null;
        $this->check($xfo === null && $fa === null, 'HDR-XFO-001', null, $xfo !== null ? 'X-Frame-Options: ' . $xfo : 'frame-ancestors ' . implode(' ', (array) $fa));

        $xcto = self::h($headers, 'x-content-type-options');
        $this->check($xcto === null || stripos($xcto, 'nosniff') === false, 'HDR-XCTO-001', $xcto, $xcto);

        $ref = self::h($headers, 'referrer-policy');
        $this->check($ref === null || stripos($ref, 'unsafe-url') !== false, 'HDR-REF-001', $ref, $ref);

        $pp = self::h($headers, 'permissions-policy');
        $this->check($pp === null, 'HDR-PP-001', null, $pp !== null ? mb_substr($pp, 0, 200) : null);

        $coop = self::h($headers, 'cross-origin-opener-policy');
        $this->check($coop === null, 'HDR-COOP-001', null, $coop);
    }

    /** @return array<string,list<string>> */
    private static function parseCsp(string $csp): array
    {
        $out = [];
        foreach (explode(';', $csp) as $part) {
            $tokens = preg_split('/\s+/', trim($part)) ?: [];
            $name = strtolower((string) array_shift($tokens));
            if ($name !== '' && !isset($out[$name])) {
                $out[$name] = $tokens;
            }
        }
        return $out;
    }

    // ------------------------------------------------------------------ Cookies

    /** @param list<array<string,mixed>> $cookies */
    private function cookies(array $cookies): void
    {
        if ($cookies === []) {
            // No cookies is a valid result, not "not checked": mark the category evaluated.
            $this->pass('CK-000');
            return;
        }
        $noSecure = $noHttpOnly = $noSameSite = $prefix = [];
        $sessionNoSecure = false;
        foreach ($cookies as $c) {
            $name = $c['name'];
            $isSession = (bool) preg_match(self::SESSION_COOKIE, $name);
            if (!$c['secure']) {
                $noSecure[] = $name;
                $sessionNoSecure = $sessionNoSecure || $isSession;
            }
            if ($isSession && !$c['httponly']) {
                $noHttpOnly[] = $name;
            }
            if ($c['samesite'] === null || ($c['samesite'] === 'None' && !$c['secure'])) {
                $noSameSite[] = $name . ($c['samesite'] === 'None' ? ' (None without Secure)' : '');
            }
            if (str_starts_with($name, '__Secure-') && !$c['secure']) {
                $prefix[] = $name;
            }
            if (str_starts_with($name, '__Host-') && (!$c['secure'] || $c['domain'] !== null || ($c['path'] ?? '') !== '/')) {
                $prefix[] = $name;
            }
        }
        $names = static fn (array $a) => array_values(array_unique($a));
        $all = $names(array_map(static fn ($c) => $c['name'], $cookies));
        $this->check($noSecure !== [], 'CK-001', $names($noSecure), $all, $sessionNoSecure ? 'high' : 'medium');
        $this->check($noHttpOnly !== [], 'CK-002', $names($noHttpOnly), null);
        $this->check($noSameSite !== [], 'CK-003', $names($noSameSite), $all);
        if ($prefix !== [] || preg_grep('/^__(?:Host|Secure)-/', $all)) {
            $this->check($prefix !== [], 'CK-004', $names($prefix), null);
        }
    }

    // ------------------------------------------------------------------ Content

    /** @param array<string,mixed> $http */
    private function content(array $http): void
    {
        $page = $http['page'];
        if ($page === null || !$page['parse_ok']) {
            return;
        }
        if ($http['page_source'] === 'https') {
            $this->check($page['mixed_active'] !== [], 'CT-001', $page['mixed_active'], null);
            $this->check($page['mixed_passive'] !== [], 'CT-002', $page['mixed_passive'], null);
        }
        if ($page['third_party_scripts'] > 0) {
            $this->check($page['third_party_no_sri'] !== [], 'CT-003', $page['third_party_no_sri'], $page['third_party_scripts'] . ' third-party scripts, all with integrity');
        }
        if ($page['forms'] > 0) {
            $this->check($page['insecure_forms'] !== [], 'CT-004', $page['insecure_forms'], $page['forms'] . ' form(s) submit over HTTPS');
        }
        foreach ($http['tech'] as $t) {
            if ($t['name'] === 'jQuery' && $t['version'] !== null) {
                $old = version_compare($t['version'], '3.5.0', '<');
                $this->check($old, 'TECH-JQ-001', 'jQuery ' . $t['version'] . ' (' . $t['evidence'] . ')', 'jQuery ' . $t['version'], null, $t['confidence'] === 'confirmed' ? 'confirmed' : 'likely');
            }
        }
    }

    // ------------------------------------------------------------------ Info disclosure

    /** @param array<string,mixed> $http */
    private function info(array $http): void
    {
        $headers = $http['final']['headers'];
        $server = self::h($headers, 'server');
        if ($server !== null) {
            $this->check((bool) preg_match('#/\d#', $server), 'INFO-001', 'Server: ' . $server, 'Server: ' . $server);
        } else {
            $this->pass('INFO-001', 'No Server header');
        }
        $pb = self::h($headers, 'x-powered-by');
        $this->check($pb !== null, 'INFO-002', 'X-Powered-By: ' . $pb, null);
        $asp = self::h($headers, 'x-aspnet-version') ?? self::h($headers, 'x-aspnetmvc-version');
        if ($asp !== null) {
            $this->fail('INFO-003', $asp);
        }
        $page = $http['page'];
        if ($page !== null) {
            $this->check($page['error_signatures'] !== [], 'INFO-004', $page['error_signatures'], null);
            $gen = $page['generator'];
            if ($gen !== null && preg_match('#(?:WordPress|Joomla|Drupal)\s*!?\s*\d+(?:\.\d+)+#i', $gen)) {
                $this->fail('INFO-006', 'generator: ' . $gen);
            } else {
                $this->pass('INFO-006');
            }
            $this->check($page['default_page'] !== null, 'INFO-007', $page['default_page'], null);
            $this->check($page['directory_listing'], 'INFO-008', $page['title'], null);
        }
    }

    // ------------------------------------------------------------------ SEO

    /** @param array<string,mixed> $http @param array<string,mixed>|null $extras */
    private function seo(array $http, ?array $extras): void
    {
        $page = $http['page'];
        if ($page === null || !$page['parse_ok']) {
            return;
        }
        if ($page['title'] === null || $page['title'] === '') {
            $this->fail('SEO-001');
        } else {
            $this->pass('SEO-001', $page['title']);
            $len = $page['title_length'];
            $this->check($len < 10 || $len > 65, 'SEO-002', $len . ' characters: "' . $page['title'] . '"', $len . ' characters');
        }
        $this->check($page['meta_description'] === null || $page['meta_description'] === '', 'SEO-003', null, $page['meta_description']);
        $descLen = (int) $page['meta_description_length'];
        if ($descLen > 0) {
            $this->check($descLen < 70 || $descLen > 160, 'SEO-020', $descLen . ' characters', $descLen . ' characters');
        }
        $this->check($page['viewport'] === null || stripos((string) $page['viewport'], 'width=device-width') === false, 'SEO-004', $page['viewport'], $page['viewport']);
        if ($page['h1_count'] === 0) {
            $this->fail('SEO-005');
        } else {
            $this->pass('SEO-005', $page['h1']);
            $this->check($page['h1_count'] > 1, 'SEO-006', $page['h1_count'] . ' H1 headings', null);
        }
        $robotsMeta = (string) $page['robots_meta'];
        $xRobots = strtolower((string) self::h($http['final']['headers'], 'x-robots-tag'));
        $metaNoindex = PageAnalyzer::hasNoindex($robotsMeta);
        $noindex = $metaNoindex || PageAnalyzer::hasNoindex($xRobots);
        $this->check($noindex, 'SEO-007', $metaNoindex ? 'robots: ' . $robotsMeta : 'X-Robots-Tag: ' . $xRobots, null);
        $this->check($page['canonical'] === null, 'SEO-010', null, $page['canonical']);
        $og = $page['og'];
        $this->check(empty($og['title']) && empty($og['image']), 'SEO-011', null, array_values(array_filter([
            isset($og['title']) ? 'og:title' : null, isset($og['description']) ? 'og:description' : null, isset($og['image']) ? 'og:image' : null,
        ])));
        $this->check($page['lang'] === null || $page['lang'] === '', 'SEO-012', null, 'lang="' . $page['lang'] . '"');
        if ($page['images'] > 0) {
            $this->check($page['images_missing_alt'] > 0, 'SEO-013', $page['images_missing_alt'] . ' of ' . $page['images'] . ' images have no alt attribute', $page['images'] . ' images');
        }
        $this->check(!$page['favicon'], 'SEO-016', 'No <link rel="icon"> in the page', null);
        $this->check($page['json_ld'] === 0, 'SEO-017', null, $page['json_ld'] . ' JSON-LD block(s)');
        $this->check($page['word_count'] < 150, 'SEO-018', '~' . $page['word_count'] . ' words', '~' . $page['word_count'] . ' words');
        $links = $page['links'];
        $this->check($links['tel'] === 0 && $links['whatsapp'] === 0, 'SEO-019', null, array_values(array_filter([
            $links['tel'] > 0 ? 'Call link' : null, $links['whatsapp'] > 0 ? 'WhatsApp link' : null,
        ])));

        // www / non-www consistency
        $variant = $http['variant'];
        $mainFinal = $http['https']['final_url'] ?? $http['http']['final_url'];
        if ($variant !== null && $mainFinal !== null) {
            $mainHost = strtolower((string) parse_url($mainFinal, PHP_URL_HOST));
            $vFinal = $variant['final_url'];
            $vHost = $vFinal !== null ? strtolower((string) parse_url($vFinal, PHP_URL_HOST)) : null;
            if ($vFinal === null) {
                $this->fail('SEO-014', 'https://' . $variant['host'] . ' failed: ' . ($variant['error'] ?? 'no response'));
            } elseif ($vHost !== $mainHost) {
                $this->fail('SEO-014', 'https://' . $variant['host'] . ' ends on ' . $vHost . ', but the main site is ' . $mainHost, 'low');
            } else {
                $this->pass('SEO-014', 'https://' . $variant['host'] . ' → ' . $vHost);
            }
        }
    }

    // ------------------------------------------------------------------ Performance

    /** @param array<string,mixed> $http */
    private function performance(array $http): void
    {
        $f = $http['final'];
        $ttfb = (int) ($f['time']['ttfb'] ?? 0);
        if ($ttfb > 0) {
            $sev = $ttfb > 1800 ? 'high' : 'medium';
            $this->check($ttfb > 800, 'PERF-001', $ttfb . ' ms to first byte', $ttfb . ' ms to first byte', $sev);
        }
        $bytes = (int) $f['bytes'];
        $this->check($bytes > 500_000, 'PERF-002', self::kb($bytes) . ' of HTML', self::kb($bytes) . ' of HTML');
        $enc = strtolower((string) self::h($f['headers'], 'content-encoding'));
        if ($bytes > 1024) {
            $this->check($enc === '' || $enc === 'identity', 'PERF-003', 'No Content-Encoding on a ' . self::kb($bytes) . ' page', 'Content-Encoding: ' . $enc);
        }
        if ($http['page_source'] === 'https' && $f['http_version'] !== '?') {
            $this->check(in_array($f['http_version'], ['1.0', '1.1'], true), 'PERF-004', 'HTTP/' . $f['http_version'], 'HTTP/' . $f['http_version']);
        }
        $page = $http['page'];
        if ($page !== null) {
            $files = $page['scripts_external'] + $page['stylesheets'];
            $this->check($files > 30, 'PERF-005', $page['scripts_external'] . ' scripts + ' . $page['stylesheets'] . ' stylesheets', $files . ' scripts and stylesheets');
        }
        if ($f['truncated']) {
            $this->fail('PERF-006', 'Stopped reading at ' . self::kb($bytes));
        }
    }

    private static function kb(int $bytes): string
    {
        return $bytes >= 1_000_000 ? round($bytes / 1_000_000, 1) . ' MB' : round($bytes / 1000) . ' KB';
    }

    // ------------------------------------------------------------------ Accessibility

    /** @param array<string,mixed> $http */
    private function accessibility(array $http): void
    {
        $page = $http['page'];
        if ($page === null || !$page['parse_ok']) {
            return;
        }
        $vp = strtolower((string) $page['viewport']);
        $blocksZoom = $vp !== '' && (preg_match('/user-scalable\s*=\s*(?:no|0)\b/', $vp) === 1
            || (preg_match('/maximum-scale\s*=\s*([0-9.]+)/', $vp, $m) === 1 && (float) $m[1] < 2.0));
        $this->check($blocksZoom, 'ACC-001', $page['viewport'], $page['viewport']);
        $this->check(($page['inputs_unlabeled'] ?? []) !== [], 'ACC-002', array_slice($page['inputs_unlabeled'] ?? [], 0, 8), null);
        $unlabeledLinks = $page['links_unlabeled'] ?? [];
        $this->check($unlabeledLinks !== [], 'ACC-003', array_slice($unlabeledLinks, 0, 8), null);
        $landmark = ($page['main_landmark'] ?? false) || ($page['skip_link'] ?? false);
        $this->check(!$landmark, 'ACC-004', null, ($page['skip_link'] ?? false) ? 'Skip-to-content link found' : '<main> landmark found');
    }

    // ------------------------------------------------------------------ Extras

    /** @param array<string,mixed> $x */
    private function extras(array $x): void
    {
        $this->check(!$x['security_txt'], 'INFO-005', null, '/.well-known/security.txt');
        if ($x['robots']['found']) {
            $this->check($x['robots']['blocks_all'], 'SEO-008', 'User-agent: * / Disallow: /', 'robots.txt found');
            $blocked = array_intersect(self::AI_BOTS, $x['robots']['blocked_bots'] ?? []);
            $this->check($blocked !== [], 'SEO-021', 'Blocked: ' . implode(', ', $blocked), 'No AI assistants blocked');
        }
        $sitemap = $x['sitemap']['url'] ?? null;
        $fromRobots = $x['sitemap']['from_robots'] ?? [];
        $this->check($sitemap === null && $fromRobots === [], 'SEO-009', 'Checked /sitemap.xml, /sitemap_index.xml, /wp-sitemap.xml and robots.txt', $sitemap ?? ($fromRobots[0] ?? null));
        if ($x['soft_404'] !== null) {
            $this->check($x['soft_404'], 'SEO-015', 'A random URL returned status 200', 'Random URL returned ' . $x['status_404']);
        }
        $this->check(!($x['llms_txt'] ?? false), 'SEO-022', null, '/llms.txt');
        $c = $x['cors'];
        if ($c !== null) {
            if ($c['reflects'] && $c['credentials']) {
                $this->fail('CORS-001', 'Access-Control-Allow-Origin: ' . ExtrasCollector::CORS_PROBE_ORIGIN . ' with credentials');
            } else {
                $this->pass('CORS-001');
            }
            $this->check($c['wildcard'], 'CORS-002', 'Access-Control-Allow-Origin: *', null);
        }
        $n = $x['cors_null'];
        if ($n !== null) {
            $this->check($n['reflects'] && $n['credentials'], 'CORS-003', 'Access-Control-Allow-Origin: null with credentials', null);
        }
    }

    // ------------------------------------------------------------------ DNS & email

    /** @param array<string,mixed> $d */
    private function dns(array $d): void
    {
        $sec = $d['dnssec'];
        if ($sec['resolver_supports']) {
            if ($sec['ds'] && $sec['servfail']) {
                $this->fail('DNS-002', 'DS record published but validation fails (SERVFAIL)');
            } elseif ($sec['ds'] || $sec['ad']) {
                $this->pass('DNS-001', $sec['ad'] ? 'Signed and validated (AD flag)' : 'DS record published');
            } else {
                $this->fail('DNS-001', 'No DS record for ' . $d['apex']);
            }
        }

        $this->check($d['caa'] === [], 'DNS-003', null, $d['caa']);

        if ($d['ns'] !== []) {
            $nets = [];
            foreach ($d['ns_ips'] as $ips) {
                foreach ($ips as $ip) {
                    $nets[implode('.', array_slice(explode('.', $ip), 0, 3))] = true;
                }
            }
            $weak = count($d['ns']) < 2 || (count($nets) === 1 && count($d['ns_ips']) >= 2);
            $this->check($weak, 'DNS-004', $d['ns'], $d['ns']);
        }

        if ($d['cname_chain'] !== [] && $d['status'] === 3) {
            $this->fail('DNS-005', $d['host'] . ' → ' . implode(' → ', $d['cname_chain']) . ' (does not resolve)', null, 'possible');
        }

        $hasMx = $d['mx'] !== [];
        $spf = $d['spf'];
        if ($spf === []) {
            if ($hasMx) {
                $this->fail('MAIL-SPF-001', 'Mail servers: ' . implode(', ', array_slice($d['mx'], 0, 3)));
            }
        } else {
            $this->pass('MAIL-SPF-001', $spf[0]);
            if (count($spf) > 1) {
                $this->fail('MAIL-SPF-003', $spf);
            } else {
                $this->pass('MAIL-SPF-003');
            }
            $record = strtolower($spf[0]);
            if (preg_match('/(?:^|\s)\+?all\b/', $record) && !preg_match('/[~?-]all\b/', $record)) {
                $this->fail('MAIL-SPF-002', $spf[0], 'high');
            } elseif (preg_match('/\?all\b/', $record)) {
                $this->fail('MAIL-SPF-002', $spf[0], 'medium');
            } elseif (!preg_match('/[~-]all\b|redirect=/', $record)) {
                $this->fail('MAIL-SPF-002', $spf[0] . ' (no "all" mechanism)', 'low');
            } else {
                $this->pass('MAIL-SPF-002', preg_match('/-all\b/', $record) ? '-all (hard fail)' : '~all (soft fail)');
            }
            $lookups = preg_match_all('/(?:^|\s)[+~?-]?(?:include:|a\b|a:|mx\b|mx:|ptr\b|ptr:|exists:|redirect=)/', $record);
            $this->check($lookups > 8, 'MAIL-SPF-004', $lookups . ' direct lookups (includes add more)', $lookups . ' direct lookups', $lookups > 10 ? 'medium' : 'low', $lookups > 10 ? 'confirmed' : 'possible');
        }

        if (!$hasMx) {
            $locked = (bool) preg_grep('/-all\b/i', $spf);
            $this->check(!$locked, 'MAIL-NULL-001', 'No MX records and no "v=spf1 -all"', 'v=spf1 -all');
        }

        $dmarc = $d['dmarc'];
        if ($dmarc === []) {
            $this->fail('MAIL-DMARC-001', $hasMx ? null : 'Recommended even for domains that send no mail', $hasMx ? 'medium' : 'low');
        } else {
            $this->pass('MAIL-DMARC-001', $dmarc[0]);
            $p = preg_match('/\bp\s*=\s*(\w+)/i', $dmarc[0], $m) ? strtolower($m[1]) : 'none';
            $this->check($p === 'none', 'MAIL-DMARC-002', 'p=' . $p, 'p=' . $p);
            $this->check(!preg_match('/\brua\s*=/i', $dmarc[0]), 'MAIL-DMARC-003', null, 'rua configured');
        }

        if ($hasMx) {
            $found = $d['dkim_selectors_found'];
            $this->check($found === [], 'MAIL-DKIM-001', 'Checked: ' . implode(', ', $d['dkim_selectors_checked']), 'Selector(s): ' . implode(', ', $found), null, 'possible');
            $this->check($d['mta_sts'] === [], 'MAIL-MTASTS-001', null, $d['mta_sts'][0] ?? null);
        }
    }
}

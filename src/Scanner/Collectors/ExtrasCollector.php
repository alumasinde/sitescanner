<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Collectors;

use SiteScanner\Scanner\Net\HttpClient;
use SiteScanner\Scanner\Target;

/**
 * Small, well-known files and behaviour probes: robots.txt, sitemap,
 * security.txt, 404 handling and CORS. All passive and bounded.
 */
final class ExtrasCollector implements Collector
{
    public const CORS_PROBE_ORIGIN = 'https://cors-probe.albatech-scanner.invalid';

    public function __construct(private readonly HttpClient $client)
    {
    }

    public function name(): string
    {
        return 'extras';
    }

    public function collect(Target $target): array
    {
        $base = 'https://' . $target->host;
        $res = $this->run($base);
        // Fall back to plain HTTP if the site has no working HTTPS at all.
        if ($res['robots']['error'] !== null && $res['probe404']['error'] !== null && $res['robots']['hops'] === []) {
            $base = 'http://' . $target->host;
            $res = $this->run($base);
        }

        $text = static function (array $chain, array $types): ?string {
            $f = $chain['final'];
            if ($f === null || $f['status'] !== 200) {
                return null;
            }
            $ct = strtolower($f['headers']['content-type'][0] ?? '');
            foreach ($types as $t) {
                if (str_contains($ct, $t)) {
                    return $f['body'];
                }
            }
            return $ct === '' ? $f['body'] : null;
        };

        // robots.txt
        $robotsBody = $text($res['robots'], ['text/plain']);
        if ($robotsBody !== null && preg_match('/<html|<!doctype/i', substr($robotsBody, 0, 500))) {
            $robotsBody = null;
        }
        $robots = self::parseRobots($robotsBody);

        // sitemap
        $sitemapFound = null;
        foreach (['sitemap', 'sitemap_index', 'wp_sitemap'] as $k) {
            $f = $res[$k]['final'];
            if ($f !== null && $f['status'] === 200 && preg_match('/<(?:urlset|sitemapindex)\b/i', $f['body'])) {
                $sitemapFound = $f['url'];
                break;
            }
        }

        // security.txt
        $sec = $text($res['securitytxt'], ['text/plain']);
        $securityTxt = $sec !== null && preg_match('/^\s*Contact\s*:/mi', $sec) && !preg_match('/<html/i', $sec);

        // llms.txt: a Markdown map of the site for AI assistants (llmstxt.org).
        $llms = $text($res['llmstxt'], ['text/plain', 'text/markdown']);
        $llmsTxt = $llms !== null && preg_match('/<html|<!doctype/i', substr($llms, 0, 500)) !== 1
            && preg_match('/^#\s+\S/m', $llms) === 1;

        // Soft 404: a random path that returns 200.
        $p404 = $res['probe404']['final'];
        $soft404 = $p404 !== null && $p404['status'] === 200;

        // CORS
        $cors = self::corsFacts($res['cors']['final']);
        $corsNull = self::corsFacts($res['cors_null']['final'], 'null');

        return [
            'base' => $base,
            'robots' => $robots + ['status' => $res['robots']['final']['status'] ?? null],
            'sitemap' => ['url' => $sitemapFound, 'from_robots' => $robots['sitemaps']],
            'security_txt' => $securityTxt,
            'llms_txt' => $llmsTxt,
            'soft_404' => $p404 === null ? null : $soft404,
            'status_404' => $p404['status'] ?? null,
            'cors' => $cors,
            'cors_null' => $corsNull,
        ];
    }

    /** @return array<string,array{hops:list<array<string,mixed>>,final:?array<string,mixed>,error:?string}> */
    private function run(string $base): array
    {
        $rand = bin2hex(random_bytes(6));
        return $this->client->chains([
            'robots' => ['url' => $base . '/robots.txt', 'maxBytes' => 64_000, 'maxHops' => 3],
            'sitemap' => ['url' => $base . '/sitemap.xml', 'maxBytes' => 16_000, 'maxHops' => 3],
            'sitemap_index' => ['url' => $base . '/sitemap_index.xml', 'maxBytes' => 16_000, 'maxHops' => 3],
            'wp_sitemap' => ['url' => $base . '/wp-sitemap.xml', 'maxBytes' => 16_000, 'maxHops' => 3],
            'securitytxt' => ['url' => $base . '/.well-known/security.txt', 'maxBytes' => 32_000, 'maxHops' => 3],
            'llmstxt' => ['url' => $base . '/llms.txt', 'maxBytes' => 32_000, 'maxHops' => 3],
            'probe404' => ['url' => $base . '/albatech-check-' . $rand, 'maxBytes' => 8_000, 'maxHops' => 4],
            'cors' => ['url' => $base . '/', 'maxBytes' => 4_000, 'maxHops' => 4, 'headers' => ['Origin: ' . self::CORS_PROBE_ORIGIN]],
            'cors_null' => ['url' => $base . '/', 'maxBytes' => 4_000, 'maxHops' => 4, 'headers' => ['Origin: null']],
        ]);
    }

    /** @return array<string,mixed> */
    private static function parseRobots(?string $body): array
    {
        $out = ['found' => $body !== null, 'blocks_all' => false, 'sitemaps' => [], 'lines' => 0, 'blocked_bots' => []];
        if ($body === null) {
            return $out;
        }
        $lines = preg_split('/\r\n|\r|\n/', $body) ?: [];
        $out['lines'] = count($lines);
        $agents = [];
        $inGroupRules = false;
        $groups = [];
        foreach ($lines as $line) {
            $line = trim(preg_replace('/#.*$/', '', $line) ?? '');
            if ($line === '' || !str_contains($line, ':')) {
                continue;
            }
            [$k, $v] = array_map('trim', explode(':', $line, 2));
            $k = strtolower($k);
            if ($k === 'sitemap') {
                if (count($out['sitemaps']) < 10) {
                    $out['sitemaps'][] = mb_substr($v, 0, 300);
                }
                continue;
            }
            if ($k === 'user-agent') {
                if ($inGroupRules) {
                    $agents = [];
                    $inGroupRules = false;
                }
                $agents[] = strtolower($v);
                continue;
            }
            if (in_array($k, ['disallow', 'allow'], true)) {
                $inGroupRules = true;
                foreach ($agents as $a) {
                    $groups[$a][] = [$k, $v];
                }
            }
        }
        $star = $groups['*'] ?? [];
        $disallowRoot = false;
        $hasAllow = false;
        foreach ($star as [$k, $v]) {
            if ($k === 'disallow' && $v === '/') {
                $disallowRoot = true;
            }
            if ($k === 'allow' && $v !== '') {
                $hasAllow = true;
            }
        }
        $out['blocks_all'] = $disallowRoot && !$hasAllow;
        // Bots with their own group that fully disallows them (no Allow overrides).
        foreach ($groups as $agent => $rules) {
            if ($agent === '*') {
                continue;
            }
            $blocked = false;
            $allowed = false;
            foreach ($rules as [$k, $v]) {
                if ($k === 'disallow' && ($v === '/' || $v === '*')) {
                    $blocked = true;
                }
                if ($k === 'allow' && $v !== '') {
                    $allowed = true;
                }
            }
            if ($blocked && !$allowed && count($out['blocked_bots']) < 80) {
                $out['blocked_bots'][] = $agent;
            }
        }
        return $out;
    }

    /** @param array<string,mixed>|null $final @return array<string,mixed>|null */
    private static function corsFacts(?array $final, string $origin = self::CORS_PROBE_ORIGIN): ?array
    {
        if ($final === null) {
            return null;
        }
        $acao = $final['headers']['access-control-allow-origin'][0] ?? null;
        $acac = strtolower($final['headers']['access-control-allow-credentials'][0] ?? '') === 'true';
        return [
            'acao' => $acao !== null ? mb_substr($acao, 0, 200) : null,
            'credentials' => $acac,
            'reflects' => $acao !== null && $acao === $origin,
            'wildcard' => $acao === '*',
        ];
    }
}

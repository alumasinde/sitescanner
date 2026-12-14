<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Collectors;

use SiteScanner\Scanner\Net\HttpClient;
use SiteScanner\Scanner\Target;

/**
 * Fetches https://host/, http://host/ and the www/non-www twin in parallel,
 * records each redirect chain, and analyses the homepage once.
 */
final class HttpCollector implements Collector
{
    public function __construct(private readonly HttpClient $client)
    {
    }

    public function name(): string
    {
        return 'http';
    }

    public function collect(Target $target): array
    {
        $requests = [
            'https' => ['url' => 'https://' . $target->host . '/', 'maxBytes' => 2_000_000],
            'http' => ['url' => 'http://' . $target->host . '/', 'maxBytes' => 64_000],
        ];
        if (($variant = $target->variant()) !== null) {
            $requests['variant'] = ['url' => 'https://' . $variant . '/', 'maxBytes' => 64_000, 'maxHops' => 6];
        }
        $res = $this->client->chains($requests);

        $https = $res['https'];
        $page = null;
        $final = $https['final'];
        $source = 'https';
        // If HTTPS is broken, analyse what plain HTTP serves so the owner still gets SEO/content feedback.
        if ($final === null && $res['http']['final'] !== null) {
            $final = $res['http']['final'];
            $source = 'http';
            if ($final['truncated'] || $final['bytes'] >= 64_000) {
                $again = $this->client->chains(['p' => ['url' => $final['url'], 'maxBytes' => 2_000_000, 'maxHops' => 3]]);
                if ($again['p']['final'] !== null) {
                    $final = $again['p']['final'];
                }
            }
        }

        $cookies = [];
        foreach ($https['hops'] as $hop) {
            foreach ($hop['headers']['set-cookie'] ?? [] as $raw) {
                $c = self::parseCookie($raw, $hop['url']);
                if ($c !== null && count($cookies) < 40) {
                    $cookies[] = $c;
                }
            }
        }

        $tech = [];
        if ($final !== null) {
            $ctype = strtolower($final['headers']['content-type'][0] ?? '');
            $isHtml = $ctype === '' || str_contains($ctype, 'html') || str_contains($ctype, 'xml');
            $page = $isHtml ? PageAnalyzer::analyze($final['body'], $final['url']) : null;
            $tech = TechDetector::detect(
                $final['headers'],
                array_map(static fn ($c) => $c['name'], $cookies),
                $isHtml ? $final['body'] : '',
                $page['script_srcs'] ?? [],
                $page['generator'] ?? null
            );
            if ($page !== null) {
                unset($page['script_srcs']);
            }
        }

        return [
            'https' => self::summarizeChain($https),
            'http' => self::summarizeChain($res['http']),
            'variant' => isset($res['variant']) ? self::summarizeChain($res['variant']) + ['host' => $variant] : null,
            'page_source' => $final !== null ? $source : null,
            'final' => $final !== null ? self::summarizeHop($final, true) : null,
            'cookies' => $cookies,
            'page' => $page,
            'tech' => $tech,
        ];
    }

    /** @param array{hops:list<array<string,mixed>>,final:?array<string,mixed>,error:?string} $chain */
    private static function summarizeChain(array $chain): array
    {
        return [
            'hops' => array_map(static fn ($h) => self::summarizeHop($h, false), $chain['hops']),
            'final_url' => $chain['final']['url'] ?? null,
            'final_status' => $chain['final']['status'] ?? null,
            'error' => $chain['error'],
        ];
    }

    /** @param array<string,mixed> $hop */
    private static function summarizeHop(array $hop, bool $allHeaders): array
    {
        $keep = $allHeaders ? null : ['location', 'strict-transport-security', 'server'];
        $headers = [];
        foreach ($hop['headers'] as $name => $values) {
            if ($keep !== null && !in_array($name, $keep, true)) {
                continue;
            }
            if ($name === 'set-cookie') {
                $values = array_map(static fn ($v) => preg_replace('/^([^=;]+)=([^;]*)/', '$1=[redacted]', $v) ?? '', $values);
            }
            $headers[$name] = array_map(static fn ($v) => mb_substr((string) $v, 0, 1500), array_slice($values, 0, 10));
        }
        return [
            'url' => mb_substr($hop['url'], 0, 500),
            'status' => $hop['status'],
            'http_version' => $hop['http_version'],
            'ip' => $hop['ip'],
            'bytes' => $hop['bytes'],
            'truncated' => $hop['truncated'],
            'time' => $hop['time'],
            'headers' => $headers,
            'error' => $hop['error'],
        ];
    }

    /** @return array<string,mixed>|null */
    public static function parseCookie(string $raw, string $url): ?array
    {
        $parts = array_map('trim', explode(';', $raw));
        $first = array_shift($parts);
        if ($first === null || !str_contains($first, '=')) {
            return null;
        }
        [$name, $value] = explode('=', $first, 2);
        $c = [
            'name' => mb_substr(trim($name), 0, 100),
            'value_length' => strlen($value),
            'secure' => false, 'httponly' => false, 'samesite' => null,
            'domain' => null, 'path' => null, 'persistent' => false,
            'set_over' => str_starts_with(strtolower($url), 'https://') ? 'https' : 'http',
        ];
        foreach ($parts as $p) {
            [$k, $v] = array_pad(explode('=', $p, 2), 2, null);
            $k = strtolower(trim($k));
            match ($k) {
                'secure' => $c['secure'] = true,
                'httponly' => $c['httponly'] = true,
                'samesite' => $c['samesite'] = ucfirst(strtolower(trim((string) $v))),
                'domain' => $c['domain'] = mb_substr(trim((string) $v), 0, 100),
                'path' => $c['path'] = mb_substr(trim((string) $v), 0, 100),
                'expires', 'max-age' => $c['persistent'] = true,
                default => null,
            };
        }
        return $c;
    }
}

<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Keywords;

use DOMDocument;
use DOMElement;
use DOMXPath;
use SiteScanner\Scanner\Net\HttpClient;
use SiteScanner\Support\Config;

/**
 * Fetches search-result pages to find who ranks for a query.
 *
 * Engine order: Brave Search API (BRAVE_SEARCH_API_KEY), then Bing's public
 * RSS output, with DuckDuckGo's HTML endpoint as a fallback per query. The
 * free Bing/DuckDuckGo endpoints are scraped pages: expect them to throttle
 * a busy server IP.
 */
final class SerpClient
{
    public function __construct(private readonly HttpClient $client)
    {
    }

    /** The engine that answers queries: 'brave', 'bing' or 'duckduckgo'. */
    public function engine(): string
    {
        if (Config::str('BRAVE_SEARCH_API_KEY') !== '') {
            return 'brave';
        }
        $engine = strtolower(Config::str('SERP_ENGINE', 'bing'));
        return in_array($engine, ['bing', 'duckduckgo'], true) ? $engine : 'bing';
    }

    /**
     * @param list<string> $queries
     * @return array<int,array{engine:string,results:list<array{position:int,title:string,url:string,host:string}>}>
     */
    public function searchMany(array $queries): array
    {
        $engine = $this->engine();
        $results = $this->run($queries, $engine);
        // Bing ignores the site: operator; DuckDuckGo honours it. Route those
        // queries there when the primary engine is Bing.
        if ($engine === 'bing') {
            $siteIdx = [];
            foreach ($queries as $i => $q) {
                if (str_starts_with(strtolower($q), 'site:')) {
                    $siteIdx[$i] = $q;
                }
            }
            if ($siteIdx !== []) {
                $ddg = $this->run(array_values($siteIdx), 'duckduckgo');
                $i = 0;
                foreach (array_keys($siteIdx) as $idx) {
                    if (($ddg[$i]['results'] ?? []) !== []) {
                        $results[$idx] = $ddg[$i];
                    }
                    $i++;
                }
            }
        }
        // Per-query fallback: retry empty results on the other free engine.
        $retry = [];
        foreach ($queries as $i => $q) {
            if (($results[$i]['results'] ?? []) === []) {
                $retry[$i] = $q;
            }
        }
        if ($retry !== [] && $engine !== 'duckduckgo') {
            $fallback = $this->run(array_values($retry), 'duckduckgo');
            $i = 0;
            foreach (array_keys($retry) as $idx) {
                if (($fallback[$i]['results'] ?? []) !== []) {
                    $results[$idx] = $fallback[$i];
                }
                $i++;
            }
        }
        return $results;
    }

    /** @param list<string> $queries @return array<int,array{engine:string,results:list<array<string,mixed>>}> */
    private function run(array $queries, string $engine): array
    {
        $reqs = [];
        foreach ($queries as $i => $q) {
            $headers = [];
            $url = match ($engine) {
                'brave' => 'https://api.search.brave.com/res/v1/web/search?count=20&q=' . urlencode($q),
                'duckduckgo' => 'https://html.duckduckgo.com/html/?kl=us-en&q=' . urlencode($q),
                default => 'https://www.bing.com/search?q=' . urlencode($q) . '&count=20&format=rss',
            };
            if ($engine === 'brave') {
                $headers = ['Accept: application/json', 'X-Subscription-Token: ' . Config::str('BRAVE_SEARCH_API_KEY')];
            }
            $reqs['q' . $i] = ['url' => $url, 'maxBytes' => 400_000, 'maxHops' => 1, 'headers' => $headers];
        }
        $res = $this->client->chains($reqs);
        $out = [];
        foreach ($queries as $i => $q) {
            $body = (string) ($res['q' . $i]['final']['body'] ?? '');
            $parsed = match ($engine) {
                'brave' => self::parseBrave($body),
                'duckduckgo' => self::parseDuckDuckGo($body),
                default => self::parseBingRss($body),
            };
            $out[$i] = ['engine' => $engine, 'results' => $parsed];
        }
        return $out;
    }

    /** @return list<array{position:int,title:string,url:string,host:string}> */
    public static function parseBrave(string $json): array
    {
        $data = json_decode($json, true);
        $items = is_array($data) ? ($data['web']['results'] ?? null) : null;
        if (!is_array($items)) {
            return [];
        }
        $out = [];
        foreach ($items as $item) {
            if (!is_array($item)) {
                continue;
            }
            $link = (string) ($item['url'] ?? '');
            $host = strtolower((string) parse_url($link, PHP_URL_HOST));
            $title = trim(strip_tags((string) ($item['title'] ?? '')));
            if ($host === '' || $title === '') {
                continue;
            }
            $out[] = ['position' => count($out) + 1, 'title' => mb_substr($title, 0, 200), 'url' => mb_substr($link, 0, 500), 'host' => $host];
            if (count($out) >= 20) {
                break;
            }
        }
        return $out;
    }

    /** @return list<array{position:int,title:string,url:string,host:string}> */
    public static function parseBingRss(string $xml): array
    {
        $out = [];
        if (!str_contains($xml, '<item')) {
            return $out;
        }
        $doc = new DOMDocument();
        $prev = libxml_use_internal_errors(true);
        $loaded = @$doc->loadXML($xml);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        if (!$loaded) {
            return $out;
        }
        foreach ($doc->getElementsByTagName('item') as $item) {
            $title = '';
            $link = '';
            foreach ($item->childNodes as $c) {
                if ($c->nodeName === 'title') {
                    $title = trim((string) $c->textContent);
                } elseif ($c->nodeName === 'link') {
                    $link = trim((string) $c->textContent);
                }
            }
            $link = self::unwrapBingLink($link);
            $host = strtolower((string) parse_url($link, PHP_URL_HOST));
            if ($title === '' || $host === '') {
                continue;
            }
            $out[] = ['position' => count($out) + 1, 'title' => mb_substr($title, 0, 200), 'url' => mb_substr($link, 0, 500), 'host' => $host];
            if (count($out) >= 20) {
                break;
            }
        }
        return $out;
    }

    /** Bing RSS wraps real URLs as u=a1<base64url> in a ck/a redirect link. */
    private static function unwrapBingLink(string $url): string
    {
        $query = (string) parse_url($url, PHP_URL_QUERY);
        if (preg_match('/(?:^|&)u=a1([A-Za-z0-9_\-]+)/', $query, $m)) {
            $b64 = strtr($m[1], '-_', '+/');
            $dec = base64_decode($b64 . str_repeat('=', (4 - strlen($b64) % 4) % 4), true);
            if (is_string($dec) && str_starts_with($dec, 'http')) {
                return $dec;
            }
        }
        return $url;
    }

    /** @return list<array{position:int,title:string,url:string,host:string}> */
    public static function parseDuckDuckGo(string $html): array
    {
        $out = [];
        if (!str_contains($html, 'result__a')) {
            return $out;
        }
        $doc = new DOMDocument();
        $prev = libxml_use_internal_errors(true);
        $loaded = @$doc->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_COMPACT);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        if (!$loaded) {
            return $out;
        }
        $xp = new DOMXPath($doc);
        foreach ($xp->query('//a[contains(@class,"result__a")]') ?: [] as $a) {
            /** @var DOMElement $a */
            $href = $a->getAttribute('href');
            $query = (string) parse_url($href, PHP_URL_QUERY);
            if (preg_match('/(?:^|&)uddg=([^&]+)/', $query, $m)) {
                $href = urldecode($m[1]);
            }
            $host = strtolower((string) parse_url($href, PHP_URL_HOST));
            $title = trim((string) $a->textContent);
            if ($title === '' || $host === '') {
                continue;
            }
            $out[] = ['position' => count($out) + 1, 'title' => mb_substr($title, 0, 200), 'url' => mb_substr($href, 0, 500), 'host' => $host];
            if (count($out) >= 20) {
                break;
            }
        }
        return $out;
    }
}

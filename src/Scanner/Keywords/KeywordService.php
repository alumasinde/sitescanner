<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Keywords;

use SiteScanner\Scanner\Collectors\PageAnalyzer;
use SiteScanner\Scanner\Net\Domain;
use SiteScanner\Scanner\Net\HttpClient;
use SiteScanner\Scanner\Target;
use SiteScanner\Support\Config;

/**
 * Keyword analysis: pulls the keywords a page targets, checks where it ranks
 * for them, and compares against the pages that do rank.
 */
final class KeywordService
{
    private const CACHE_TTL = 1800;
    private const SERP_KEYWORDS = 8;
    private const CACHE_VERSION = 'v2';
    /** Place names that already make a query local. */
    private const LOCATIONS = ['kenya', 'nairobi', 'mombasa', 'kisumu', 'nakuru', 'eldoret', 'thika', 'machakos', 'nyeri', 'kiambu', 'westlands', 'karen', 'kilimani', 'cbd', 'east africa', 'africa'];
    /**
     * Big platforms and navigational destinations. They rank for almost
     * everything, so they are not competitors a small business can learn from.
     */
    private const NOT_COMPETITORS = [
        'google', 'bing', 'yahoo', 'duckduckgo', 'youtube', 'wikipedia', 'facebook', 'twitter', 'x',
        'instagram', 'linkedin', 'tiktok', 'reddit', 'pinterest', 'amazon', 'apple', 'microsoft',
        'office', 'office365', 'outlook', 'live', 'whatsapp', 'quora', 'medium', 'github', 'zhihu',
        'cambridge', 'merriam-webster', 'dictionary', 'britannica', 'canva', 'wix', 'wordpress',
        'blogspot', 'yelp', 'tripadvisor', 'indeed', 'glassdoor', 'jiji', 'pigiame', 'scribd',
        'slideshare', 'issuu', 'play', 'apps', 'about', 'support', 'help',
    ];
    private const COMPETITOR_PAGES = 6;

    public function __construct(private readonly HttpClient $client)
    {
    }

    /** @return array<string,mixed> */
    public function analyze(string $url): array
    {
        $target = Target::parse($url);
        $cached = $this->cache($target->host);
        if ($cached !== null) {
            return $cached + ['cached' => true];
        }

        $base = 'https://' . $target->host;
        $first = $this->client->chains([
            'page' => ['url' => $base . '/', 'maxBytes' => 1_200_000],
            'robots' => ['url' => $base . '/robots.txt', 'maxBytes' => 64_000],
            'sitemap' => ['url' => $base . '/sitemap.xml', 'maxBytes' => 1_500_000],
        ]);

        $page = $first['page']['final'];
        if ($page === null || !is_array($page)) {
            return $this->fail($target->host, 'Could not load https://' . $target->host . ' (' . ($first['page']['error'] ?? 'no response') . ')');
        }
        $body = (string) ($page['body'] ?? '');
        $isHtml = str_contains(strtolower((string) ($page['headers']['content-type'][0] ?? 'text/html')), 'html') || str_contains(substr($body, 0, 500), '<');
        if (!$isHtml || trim($body) === '') {
            return $this->fail($target->host, 'The page did not return readable HTML (status ' . ($page['status'] ?? '?') . ').');
        }

        $finalUrl = (string) $page['url'];
        $pagePath = (string) (parse_url($finalUrl, PHP_URL_PATH) ?: '/');
        $facts = PageAnalyzer::analyze($body, $finalUrl);
        $extracted = KeywordExtractor::extract($body, 80);
        $brand = self::brandLabel($target->host);
        $local = self::isKenyan($target->host, (string) $facts['title'] . ' ' . (string) $facts['meta_description']);
        $targets = self::pickTargets($extracted['keywords'], $brand, self::SERP_KEYWORDS);

        $robotsBody = self::textBody($first['robots']);
        $robotsBlocked = $robotsBody !== null && self::robotsBlocksPath($robotsBody, $pagePath);

        $sitemap = self::sitemapInfo(self::textBody($first['sitemap']), $robotsBody);

        // Search results for the top keywords + a site: index check.
        $serp = new SerpClient($this->client);
        $queries = array_map(static fn (array $t): string => $local ? self::localise($t['keyword']) : $t['keyword'], $targets);
        $siteIdx = count($queries);
        $queries[] = 'site:' . $target->host;
        $serps = $serp->searchMany($queries);

        $yourKeywords = [];
        $competitorUrls = [];
        $competitorAgg = [];
        $serpOk = 0;
        foreach ($targets as $i => $t) {
            $kw = $t['keyword'];
            $results = $serps[$i]['results'] ?? [];
            // Empty after every engine/fallback means the engines gave us nothing
            // (throttled, blocked, no index coverage). It is NOT proof of rank.
            $noData = $results === [];
            if (!$noData) {
                $serpOk++;
            }
            $position = null;
            $positionPage = null;
            foreach ($results as $r) {
                if (Domain::sameSite($r['host'], $target->host)) {
                    $position = $r['position'];
                    $positionPage = $r['url'];
                    break;
                }
            }
            $yourKeywords[] = [
                'keyword' => $kw,
                'query' => $queries[$i],
                'score' => $t['score'],
                'in' => $t['in'],
                'checked' => count($results),
                'position' => $position,
                'noData' => $noData,
                'page' => $positionPage,
                'results' => $results,
                'engine' => $serps[$i]['engine'] ?? $serp->engine(),
            ];
            $seenThisQuery = [];
            foreach ($results as $r) {
                if (Domain::sameSite($r['host'], $target->host)) {
                    continue;
                }
                $cHost = Domain::registrable($r['host']);
                if ($cHost === '' || !self::isCompetitor($cHost, $queries[$i])) {
                    continue;
                }
                // canva.com and canva.cn are one competitor; count each once per query.
                $key = self::brandLabel($cHost);
                if (isset($seenThisQuery[$key])) {
                    continue;
                }
                $seenThisQuery[$key] = true;
                $competitorAgg[$key] = $competitorAgg[$key] ?? ['host' => $cHost, 'hits' => 0, 'best' => 99, 'url' => $r['url'], 'keywords' => []];
                $competitorAgg[$key]['hits']++;
                $competitorAgg[$key]['keywords'][] = $kw;
                if ($r['position'] < $competitorAgg[$key]['best']) {
                    $competitorAgg[$key]['best'] = $r['position'];
                    $competitorAgg[$key]['url'] = $r['url'];
                }
            }
        }
        $competitorSorted = $competitorAgg;
        usort($competitorSorted, static fn (array $a, array $b) => [$b['hits'], $a['best']] <=> [$a['hits'], $b['best']]);
        $competitors = array_slice($competitorSorted, 0, 10);
        foreach (array_slice($competitorSorted, 0, self::COMPETITOR_PAGES) as $c) {
            $competitorUrls[$c['host']] = $c['url'];
        }

        // Fetch competitor pages + child sitemaps in one parallel batch.
        $reqs = [];
        foreach (array_slice($competitorUrls, 0, self::COMPETITOR_PAGES, true) as $cHost => $cUrl) {
            if (preg_match('#^https?://#i', $cUrl)) {
                $reqs['c_' . $cHost] = ['url' => $cUrl, 'maxBytes' => 800_000];
            }
        }
        foreach (array_slice($sitemap['children'], 0, 4, true) as $j => $child) {
            $reqs['sm_' . $j] = ['url' => $child, 'maxBytes' => 1_500_000];
        }
        $pages = $reqs !== [] ? $this->client->chains($reqs) : [];

        // A sitemap listed only in robots.txt counts as found once it loads.
        $fromRobotsOnly = !$sitemap['found'] && $sitemap['children'] !== [];
        foreach ($sitemap['children'] as $j => $_) {
            $childXml = self::textBody($pages['sm_' . $j] ?? ['final' => null]);
            if ($childXml !== null && preg_match('/<(?:urlset|sitemapindex)\b/i', $childXml)) {
                $sitemap['found'] = true;
                $sitemap['urlCount'] = ($sitemap['urlCount'] ?? 0) + self::countSitemapUrls($childXml);
            }
        }
        $sitemap['urlCount'] = ($sitemap['urlCount'] ?? 0) + $sitemap['directUrls'];
        if ($sitemap['found'] && $sitemap['urlCount'] === 0) {
            $sitemap['urlCount'] = null; // only nested indexes we did not follow: count unknown
        }
        if (!$sitemap['found'] && $fromRobotsOnly) {
            $sitemap['url'] = null;
        }
        unset($sitemap['children'], $sitemap['directUrls']);

        // Phrases the competitors put in their title/description/headings that the
        // target page does not use anywhere. Error, consent and bot-check pages
        // are skipped so their boilerplate never shows up as "keywords".
        $ownText = ' ' . implode(' ', array_column($extracted['keywords'], 'keyword')) . ' ' . mb_strtolower(strip_tags($body)) . ' ';
        $compKw = [];
        $compAnalysed = 0;
        foreach ($competitorUrls as $cHost => $cUrl) {
            $final = $pages['c_' . $cHost]['final'] ?? null;
            $cBody = (string) ($final['body'] ?? '');
            if ((int) ($final['status'] ?? 0) !== 200 || $cBody === '') {
                continue;
            }
            $cx = KeywordExtractor::extract($cBody, 60);
            if ($cx['word_count'] < 150 || self::looksLikeErrorPage($cBody)) {
                continue;
            }
            $compAnalysed++;
            $cBrand = self::brandLabel($cHost);
            foreach ($cx['keywords'] as $k) {
                $phrase = $k['keyword'];
                if (substr_count($phrase, ' ') < 1 || array_intersect($k['in'], ['title', 'meta description', 'h1', 'h2']) === []) {
                    continue;
                }
                if (str_contains($phrase, $cBrand) || ($brand !== '' && str_contains($phrase, $brand)) || str_contains($ownText, ' ' . $phrase . ' ')) {
                    continue;
                }
                $compKw[$phrase] = $compKw[$phrase] ?? ['keyword' => $phrase, 'usedBy' => [], 'best' => 99, 'score' => 0];
                $compKw[$phrase]['usedBy'][] = $cHost;
                $compKw[$phrase]['score'] += $k['score'];
                $compKw[$phrase]['best'] = min($compKw[$phrase]['best'], $competitorAgg[self::brandLabel($cHost)]['best'] ?? 99);
            }
        }
        // Drop fragments of a longer phrase from the same competitors.
        $compKw = self::dropFragments($compKw);
        usort($compKw, static fn (array $a, array $b) => [count($b['usedBy']), $b['score']] <=> [count($a['usedBy']), $a['score']]);
        $compKeywords = array_map(static function (array $k) {
            unset($k['score']);
            $k['usedBy'] = array_values(array_unique($k['usedBy']));
            $k['best'] = $k['best'] === 99 ? null : $k['best'];
            return $k;
        }, array_slice($compKw, 0, 12));

        // Indexing & crawl status.
        $headers = array_change_key_case((array) ($page['headers'] ?? []), CASE_LOWER);
        $xRobots = strtolower(implode(', ', (array) ($headers['x-robots-tag'] ?? [])));
        $robotsMeta = strtolower((string) ($facts['robots_meta'] ?? ''));
        $metaNoindex = PageAnalyzer::hasNoindex($robotsMeta);
        $noindex = $metaNoindex || PageAnalyzer::hasNoindex($xRobots);
        // site: results are only meaningful when they point at the domain itself.
        // An empty result set is ambiguous (not indexed vs engine returned
        // nothing), so report unknown instead of a misleading zero.
        $siteResults = array_values(array_filter(
            $serps[$siteIdx]['results'] ?? [],
            static fn (array $r): bool => Domain::sameSite($r['host'], $target->host)
        ));
        if (($serps[$siteIdx]['results'] ?? []) !== []) {
            $serpOk++;
        }

        $blockers = [];
        if ($noindex) {
            $blockers[] = $metaNoindex ? 'noindex in the meta robots tag' : 'noindex in the X-Robots-Tag header';
        }
        if ($robotsBlocked) {
            $blockers[] = 'robots.txt disallows ' . $pagePath;
        }
        $status = (int) ($page['status'] ?? 0);
        if ($status !== 200) {
            $blockers[] = 'the page answers with HTTP ' . $status;
        }

        $report = [
            'host' => $target->host,
            'generatedAt' => gmdate('c'),
            'url' => $finalUrl,
            'title' => $facts['title'],
            'wordCount' => $extracted['word_count'],
            'ms' => (int) (($page['time']['total'] ?? 0) ?: (($page['time']['ttfb'] ?? 0))),
            'engine' => $serp->engine(),
            'serp' => ['engine' => $serp->engine(), 'ok' => $serpOk, 'total' => count($queries)],
            'yourKeywords' => $yourKeywords,
            'competitors' => array_map(static fn (array $c) => ['host' => $c['host'], 'url' => $c['url'], 'hits' => $c['hits'], 'best' => $c['best'] === 99 ? null : $c['best'], 'keywords' => array_values(array_unique($c['keywords']))], $competitors),
            'competitorKeywords' => $compKeywords,
            'indexing' => [
                'indexable' => $blockers === [] && $status === 200,
                'blockers' => $blockers,
                'status' => $status,
                'robotsFound' => $robotsBody !== null,
                'pathBlocked' => $robotsBlocked,
                'canonical' => $facts['canonical'],
                'sitemap' => $sitemap,
                'siteResults' => $siteResults !== []
                    ? ['count' => count($siteResults), 'sample' => array_column(array_slice($siteResults, 0, 5), 'title')]
                    : null,
            ],
        ];
        $report['local'] = $local;
        $report['recommendations'] = self::recommendations($report, $facts, $extracted['word_count'], $targets, $local, $compAnalysed);

        // Don't cache a run where every search engine came back empty (throttled
        // or quota hit): the next visitor should get a fresh attempt, not 30
        // minutes of "no data".
        if ($serpOk > 0) {
            $this->cache($target->host, $report);
        }
        return $report;
    }

    /** @return array{found:bool,url:?string,directUrls:int,urlCount:?int,children:list<string>} */
    private static function sitemapInfo(?string $xml, ?string $robotsBody): array
    {
        $out = ['found' => false, 'url' => null, 'directUrls' => 0, 'urlCount' => null, 'children' => []];
        $candidate = $xml;
        $fromRobots = [];
        if (is_string($robotsBody) && preg_match_all('/^sitemap:\s*(\S+)/mi', $robotsBody, $m)) {
            $fromRobots = $m[1];
        }
        if ($candidate === null && $fromRobots !== []) {
            // Robots-listed sitemaps are fetched by the caller next round; mark found-from-robots.
            $out['url'] = $fromRobots[0];
            $out['children'] = [$fromRobots[0]];
            return $out;
        }
        if ($candidate === null) {
            return $out;
        }
        $out['found'] = true;
        if (preg_match_all('/<sitemap[^>]*>.*?<loc>([^<]+)<\/loc>/si', $candidate, $m)) {
            $out['children'] = array_map('html_entity_decode', array_slice($m[1], 0, 8));
        }
        $out['directUrls'] = self::countSitemapUrls($candidate);
        return $out;
    }

    private static function countSitemapUrls(string $xml): int
    {
        return preg_match_all('/<url[^>]*>.*?<loc>/si', $xml) ?: 0;
    }

    private static function textBody(array $chain): ?string
    {
        $body = $chain['final']['body'] ?? null;
        $status = (int) ($chain['final']['status'] ?? 0);
        if (!is_string($body) || $body === '' || $status >= 400) {
            return null;
        }
        return $body;
    }

    /**
     * Would Googlebot be blocked from this path? Uses the Googlebot group when
     * there is one, otherwise User-agent: *, and Google's precedence rules:
     * the longest matching rule wins and Allow wins a tie. Groups for other
     * bots (GPTBot, CCBot...) do not affect the result.
     */
    public static function robotsBlocksPath(string $robots, string $path): bool
    {
        $groups = [];
        $agents = [];
        $inRules = false;
        foreach (preg_split('/\r\n|\r|\n/', $robots) ?: [] as $line) {
            $line = trim(preg_replace('/#.*$/', '', $line) ?? '');
            if ($line === '' || !str_contains($line, ':')) {
                continue;
            }
            [$k, $v] = array_map('trim', explode(':', $line, 2));
            $k = strtolower($k);
            if ($k === 'user-agent') {
                if ($inRules) {
                    $agents = [];
                    $inRules = false;
                }
                $agent = strtolower($v);
                $agents[] = $agent;
                $groups[$agent] = $groups[$agent] ?? [];
                continue;
            }
            if ($k === 'allow' || $k === 'disallow') {
                $inRules = true;
                foreach ($agents as $a) {
                    $groups[$a][] = [$k, $v];
                }
            }
        }
        $rules = $groups['googlebot'] ?? $groups['*'] ?? [];
        $verdict = null;
        $bestLen = -1;
        foreach ($rules as [$type, $pattern]) {
            if ($pattern === '' || !self::robotsMatch($pattern, $path)) {
                continue;
            }
            $len = strlen($pattern);
            if ($len > $bestLen || ($len === $bestLen && $type === 'allow')) {
                $verdict = $type;
                $bestLen = $len;
            }
        }
        return $verdict === 'disallow';
    }

    private static function robotsMatch(string $pattern, string $path): bool
    {
        $anchored = str_ends_with($pattern, '$');
        if ($anchored) {
            $pattern = substr($pattern, 0, -1);
        }
        $regex = '#^' . str_replace('\*', '.*', preg_quote($pattern, '#')) . ($anchored ? '$' : '') . '#';
        return (bool) preg_match($regex, $path);
    }

    /** "albatechsolutions" for www.albatechsolutions.co.ke. */
    private static function brandLabel(string $host): string
    {
        return explode('.', Domain::registrable(strtolower($host)))[0] ?? '';
    }

    private static function isKenyan(string $host, string $text): bool
    {
        return str_ends_with($host, '.ke') || (bool) preg_match('/\b(kenya|nairobi)\b/i', $text);
    }

    /** Adds "kenya" to a phrase that has no place name, so results match local searchers. */
    private static function localise(string $phrase): string
    {
        foreach (self::LOCATIONS as $loc) {
            if (preg_match('/\b' . preg_quote($loc, '/') . '\b/', $phrase)) {
                return $phrase;
            }
        }
        return $phrase . ' kenya';
    }

    /**
     * The phrases worth checking rankings for: 2-3 word phrases, no brand name,
     * and no phrase that is just a piece of one already picked. Single words
     * ("business", "systems") are only used when the page has nothing better:
     * nobody can rank for them and the results are meaningless.
     * @param list<array{keyword:string,score:int,in:list<string>}> $keywords
     * @return list<array{keyword:string,score:int,in:list<string>}>
     */
    public static function pickTargets(array $keywords, string $brand, int $limit): array
    {
        $isBrand = static function (string $phrase) use ($brand): bool {
            if ($brand === '') {
                return false;
            }
            foreach (explode(' ', $phrase) as $w) {
                if ($w === $brand || (mb_strlen($w) >= 5 && str_starts_with($brand, $w))) {
                    return true;
                }
            }
            return false;
        };
        $picked = [];
        // Two phrases overlap when one contains the other or they share a word
        // pair ("handles kra pin" vs "kra pin registration").
        $pairs = static function (string $p): array {
            $w = explode(' ', $p);
            $out = [];
            for ($i = 0; $i < count($w) - 1; $i++) {
                $out[] = $w[$i] . ' ' . $w[$i + 1];
            }
            return $out;
        };
        // "services kenya" is just "services" plus a place: compare without place names.
        $core = static fn (string $p): string => trim((string) preg_replace('/\s+/', ' ', (string) preg_replace('/\b(' . implode('|', self::LOCATIONS) . ')\b/', ' ', $p)));
        $overlaps = static function (string $a, string $b) use ($pairs, $core): bool {
            $ca = $core($a);
            $cb = $core($b);
            if ($ca === '' || $cb === '') {
                return true;
            }
            return str_contains(" $ca ", " $cb ") || str_contains(" $cb ", " $ca ") || array_intersect($pairs($ca), $pairs($cb)) !== [];
        };
        // Search phrases are what a page puts in its title and headings, or
        // repeats in its text; one-off sentence fragments are not.
        $strong = static fn (array $k): bool => array_intersect($k['in'], ['title', 'h1', 'h2', 'h3']) !== []
            || (in_array('content', $k['in'], true) && $k['score'] >= 9);
        foreach ([true, false] as $multiWordOnly) {
            foreach ($keywords as $k) {
                if (count($picked) >= $limit) {
                    break 2;
                }
                $multi = str_contains($k['keyword'], ' ');
                if ($multi !== $multiWordOnly || $isBrand($k['keyword']) || !$strong($k)) {
                    continue;
                }
                if (!$multi && (count($picked) >= 3 || mb_strlen($k['keyword']) < 4)) {
                    continue;
                }
                foreach ($picked as $p) {
                    if ($overlaps($p['keyword'], $k['keyword'])) {
                        continue 2;
                    }
                }
                $picked[] = $k;
            }
        }
        return $picked;
    }

    /** Competitor = an ordinary site, not a platform, a government office or the query's own namesake. */
    private static function isCompetitor(string $registrable, string $query): bool
    {
        $label = self::brandLabel($registrable);
        if ($label === '' || in_array($label, self::NOT_COMPETITORS, true)) {
            return false;
        }
        if (preg_match('/\.(go|gov|mil|ac|edu)\.[a-z]{2}$|\.(gov|mil|edu|int)$/', $registrable)) {
            return false;
        }
        // "kra" → kra.go.ke, "canva templates" → canva.com: navigational, not competition.
        return !in_array($label, explode(' ', $query), true);
    }

    private static function looksLikeErrorPage(string $html): bool
    {
        $head = mb_strtolower(mb_substr(strip_tags($html), 0, 3000));
        foreach (['just a moment', 'access denied', 'attention required', 'verify you are human', 'enable javascript', 'something went wrong', 'page not found', 'are you a robot', 'captcha', 'temporarily unavailable', 'be right back', 'designing again soon'] as $needle) {
            if (str_contains($head, $needle)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array<string,array{keyword:string,usedBy:list<string>,best:int,score:int}> $kw
     * @return array<string,array{keyword:string,usedBy:list<string>,best:int,score:int}>
     */
    private static function dropFragments(array $kw): array
    {
        foreach ($kw as $a => $ka) {
            foreach ($kw as $b => $kb) {
                if ($a !== $b && str_contains(" $b ", " $a ") && count($kb['usedBy']) >= count($ka['usedBy'])) {
                    unset($kw[$a]);
                    continue 2;
                }
            }
        }
        return $kw;
    }

    /**
     * Plain-language next steps, most important first.
     * @param array<string,mixed> $r the report so far
     * @param array<string,mixed> $facts PageAnalyzer facts
     * @param list<array{keyword:string,score:int,in:list<string>}> $targets
     * @return list<array{priority:string,title:string,detail:string}>
     */
    public static function recommendations(array $r, array $facts, int $words, array $targets, bool $local, int $compAnalysed): array
    {
        $out = [];
        $add = static function (string $priority, string $title, string $detail) use (&$out): void {
            $out[] = ['priority' => $priority, 'title' => $title, 'detail' => $detail];
        };
        $ix = $r['indexing'];
        foreach ($ix['blockers'] as $b) {
            $add('high', 'Search engines are blocked from this page', 'Cause: ' . $b . '. Fix this first: nothing else on this list matters while the page cannot be indexed.');
        }

        $kws = $r['yourKeywords'];
        $withData = array_values(array_filter($kws, static fn (array $k): bool => !$k['noData']));
        $ranking = array_values(array_filter($withData, static fn (array $k): bool => $k['position'] !== null));
        if ($withData !== [] && $ranking === []) {
            $first = $kws[0]['query'] ?? '';
            $add('high', 'Not in the top results for any of your main phrases',
                'This page does not appear for any of the ' . count($withData) . ' phrases it targets. A homepage rarely ranks for several services at once. '
                . 'Give each service its own page built around one phrase (for example "' . $first . '"): use it in the page title, the H1, the first paragraph and the URL, '
                . 'and link to that page from your homepage menu.');
        }
        foreach ($ranking as $k) {
            if ($k['position'] > 3) {
                $add('medium', 'Close to the top for "' . $k['query'] . '" (#' . $k['position'] . ')',
                    'You are already on page one. Strengthen the ranking page: add detail (prices, FAQs, examples), link to it from your other pages, and ask happy clients for a Google review that mentions the service.');
            }
        }

        $title = (string) ($facts['title'] ?? '');
        $titleParts = preg_split('/[,|&\x{2013}\x{2014}]+|\s-\s/u', $title) ?: [];
        if ($title === '') {
            $add('high', 'The page has no title', 'Add a <title> of 50-60 characters that starts with your main service and location, e.g. "Web Design in Nairobi | Your Company".');
        } else {
            if (count(array_filter($titleParts, static fn ($p) => trim($p) !== '')) >= 4) {
                $add('medium', 'The title targets too many things at once',
                    'Your title covers ' . (count($titleParts) - 1) . ' different topics ("' . $title . '"). Lead with the single service you most want to be found for, and move the others to their own pages.');
            }
            if (mb_strlen($title) > 65) {
                $add('low', 'The title is too long (' . mb_strlen($title) . ' characters)', 'Google cuts titles at about 60 characters. Put the main phrase first and shorten the rest.');
            }
            if ($local && !preg_match('/\b(kenya|nairobi|mombasa|kisumu|nakuru|eldoret)\b/i', $title)) {
                $add('medium', 'Your location is missing from the title', 'Most of your customers search with a place name ("web design nairobi"). Add your town or "Kenya" to the title and the H1.');
            }
        }
        $desc = (string) ($facts['meta_description'] ?? '');
        if ($desc === '') {
            $add('medium', 'No meta description', 'Write 140-160 characters that say what you offer, where, and a call to action. Google often shows it under your link, and a good one gets more clicks.');
        } elseif (mb_strlen($desc) < 70 || mb_strlen($desc) > 170) {
            $add('low', 'Meta description length is off (' . mb_strlen($desc) . ' characters)', 'Aim for 140-160 characters so it is not cut off or too thin.');
        }
        $h1 = mb_strtolower((string) ($facts['h1'] ?? ''));
        $main = $targets[0]['keyword'] ?? null;
        if ((int) ($facts['h1_count'] ?? 0) === 0) {
            $add('medium', 'No H1 heading', 'Add one H1 that states your main service in plain words' . ($main !== null ? ' (e.g. containing "' . $main . '")' : '') . '.');
        } elseif ($main !== null && !str_contains($h1, $main)) {
            $add('low', 'Your main phrase is not in the H1', 'The H1 is "' . ($facts['h1'] ?? '') . '". Including "' . $main . '" tells search engines what the page is about.');
        }
        if ($words < 300) {
            $add('medium', 'Thin content (' . $words . ' words)', 'Pages with under 300 words rarely rank. Explain each service, who it is for, prices or packages, and answer common questions.');
        }
        if ($r['competitorKeywords'] !== []) {
            $phrases = array_slice(array_column($r['competitorKeywords'], 'keyword'), 0, 5);
            $add('medium', 'Topics your competitors cover and you do not',
                'Pages that outrank you focus on: "' . implode('", "', $phrases) . '". Add sections (or dedicated pages) for the ones that match services you offer.');
        }
        if (!$ix['sitemap']['found']) {
            $add('medium', 'No XML sitemap found', 'Create /sitemap.xml (most CMSs and SEO plugins generate one), list it in robots.txt, and submit it in Google Search Console and Bing Webmaster Tools.');
        }
        if (($ix['canonical'] ?? null) === null) {
            $add('low', 'No canonical tag', 'Add <link rel="canonical" href="https://' . $r['host'] . '/"> so search engines treat www/non-www and tracking-parameter URLs as one page.');
        }
        $add('low', 'Check real Google data in Search Console',
            'This tool samples public results. Google Search Console (free) shows the exact phrases you appear for, your average position and clicks. Verify ' . $r['host'] . ' there if you have not yet.');

        $order = ['high' => 0, 'medium' => 1, 'low' => 2];
        usort($out, static fn (array $a, array $b) => $order[$a['priority']] <=> $order[$b['priority']]);
        return $out;
    }

    /** @return array<string,mixed>|null */
    private function cache(string $host, ?array $write = null): ?array
    {
        $dir = Config::root('storage/cache/keywords');
        if ($dir === '' || (!is_dir($dir) && !@mkdir($dir, 0775, true))) {
            return null;
        }
        $file = $dir . '/' . substr(hash('sha256', self::CACHE_VERSION . '|' . $host), 0, 32) . '.json';
        if ($write === null) {
            if (is_file($file) && filemtime($file) > time() - self::CACHE_TTL) {
                $data = json_decode((string) file_get_contents($file), true);
                return is_array($data) ? $data : null;
            }
            return null;
        }
        @file_put_contents($file, json_encode($write));
        return null;
    }

    /** @return array<string,mixed> */
    private function fail(string $host, string $message): array
    {
        return ['host' => $host, 'error' => $message];
    }
}

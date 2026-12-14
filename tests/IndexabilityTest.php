<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Collectors\PageAnalyzer;
use SiteScanner\Scanner\Keywords\KeywordService;
use SiteScanner\Scanner\Keywords\SerpClient;
use SiteScanner\Scanner\Rules\RuleEngine;

/**
 * noindex detection, robots.txt path blocking and the Brave parser.
 */
final class IndexabilityTest extends TestCase
{
    /** @return array<string,array{0:?string,1:?string,2:bool}> */
    public static function noindexCases(): array
    {
        return [
            'noindex' => ['noindex, follow', null, true],
            'none' => ['none', null, true],
            'max-image-preview:none is not noindex' => ['index, follow, max-image-preview:none', null, false],
            'max-snippet' => ['max-snippet:-1, max-video-preview:-1', null, false],
            'header noindex' => [null, 'noindex', true],
            'header none' => [null, 'none', true],
            'header for googlebot' => [null, 'googlebot: noindex', true],
            'header for another bot only' => [null, 'otherbot: noindex, nofollow', false],
            'empty' => ['', '', false],
        ];
    }

    #[DataProvider('noindexCases')]
    public function testHasNoindex(?string $meta, ?string $header, bool $expected): void
    {
        self::assertSame($expected, PageAnalyzer::hasNoindex($meta, $header));
    }

    public function testSeoRuleDoesNotFlagMaxImagePreviewNone(): void
    {
        $html = '<!doctype html><html lang="en"><head><title>Acme Web Design Nairobi</title>'
            . '<meta name="robots" content="index, follow, max-image-preview:none"></head><body><h1>Hi</h1></body></html>';
        $page = PageAnalyzer::analyze($html, 'https://acme.co.ke/');
        $http = [
            'http' => ['hops' => [], 'final_url' => null, 'error' => null],
            'https' => ['hops' => [], 'final_url' => 'https://acme.co.ke/', 'error' => null],
            'variant' => null,
            'page_source' => 'https',
            'final' => ['url' => 'https://acme.co.ke/', 'status' => 200, 'http_version' => '2', 'ip' => '1.1.1.1',
                'bytes' => strlen($html), 'truncated' => false, 'time' => ['ttfb' => 100], 'headers' => []],
            'cookies' => [],
            'page' => $page,
            'tech' => [],
        ];
        $seo7 = array_values(array_filter((new RuleEngine())->evaluate(['http' => $http]), static fn ($f) => $f['id'] === 'SEO-007'));
        self::assertCount(1, $seo7);
        self::assertSame('pass', $seo7[0]['status']);
    }

    /** @return array<string,array{0:string,1:string,2:bool}> */
    public static function robotsCases(): array
    {
        return [
            'blocks everything' => ["User-agent: *\nDisallow: /", '/', true],
            'only AI bots blocked' => ["User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nDisallow: /wp-admin/", '/', false],
            'allow wins over shorter disallow' => ["User-agent: *\nDisallow: /\nAllow: /\$", '/', false],
            'longest match wins' => ["User-agent: *\nDisallow: /shop\nAllow: /shop/", '/shop/item', false],
            'wildcard' => ["User-agent: *\nDisallow: /*?sort=", '/list?sort=asc', true],
            'googlebot group overrides star' => ["User-agent: *\nDisallow: /\n\nUser-agent: Googlebot\nAllow: /", '/', false],
            'empty disallow' => ["User-agent: *\nDisallow:", '/', false],
        ];
    }

    #[DataProvider('robotsCases')]
    public function testRobotsBlocksPath(string $robots, string $path, bool $expected): void
    {
        self::assertSame($expected, KeywordService::robotsBlocksPath($robots, $path));
    }

    public function testParseBrave(): void
    {
        $json = '{"web":{"results":[{"title":"<strong>Acme</strong> Web Design","url":"https://acme.co.ke/"},'
            . '{"title":"List","url":"https://bloglist.example.com/x"},{"title":"","url":"https://skip.example"}]}}';
        $r = SerpClient::parseBrave($json);
        self::assertCount(2, $r);
        self::assertSame(['position' => 1, 'title' => 'Acme Web Design', 'url' => 'https://acme.co.ke/', 'host' => 'acme.co.ke'], $r[0]);
        self::assertSame([], SerpClient::parseBrave('{"error":"quota"}'));
        self::assertSame([], SerpClient::parseBrave('not json'));
    }
}

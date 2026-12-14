<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Keywords\SerpClient;

final class SerpClientTest extends TestCase
{
    private const BING_RSS = <<<'XML'
        <?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0"><channel>
        <item><title>Acme Web Design Nairobi</title>
            <link>https://www.bing.com/ck/a?p=1&amp;u=a1aHR0cHM6Ly9hY21lLmNvLmtlLw==&amp;ntb=1</link>
            <description>Web design agency in Nairobi.</description></item>
        <item><title>Top 10 Designers - Bloglist</title>
            <link>https://bloglist.example.com/top-designers</link>
            <description>A list.</description></item>
        </channel></rss>
        XML;

    private const DDG_HTML = <<<'HTML'
        <!doctype html><html><body>
        <div class="result results_links">
            <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Facme.co.ke%2F&amp;rut=abc">Acme Web Design</a>
        </div>
        <div class="result results_links">
            <a class="result__a" href="https://bloglist.example.com/x">Second</a>
        </div>
        </body></html>
        HTML;

    public function testBingRssParsingAndLinkUnwrap(): void
    {
        $r = SerpClient::parseBingRss(self::BING_RSS);
        self::assertCount(2, $r);
        self::assertSame('https://acme.co.ke/', $r[0]['url'], 'ck/a links must be unwrapped');
        self::assertSame('acme.co.ke', $r[0]['host']);
        self::assertSame(1, $r[0]['position']);
        self::assertSame('bloglist.example.com', $r[1]['host']);
    }

    public function testDuckDuckGoParsing(): void
    {
        $r = SerpClient::parseDuckDuckGo(self::DDG_HTML);
        self::assertCount(2, $r);
        self::assertSame('https://acme.co.ke/', $r[0]['url'], 'uddg param must be decoded');
        self::assertSame('acme.co.ke', $r[0]['host']);
    }

    public function testBadInputReturnsEmpty(): void
    {
        self::assertSame([], SerpClient::parseBingRss('not xml at all'));
        self::assertSame([], SerpClient::parseBingRss(''));
        self::assertSame([], SerpClient::parseDuckDuckGo('<html><body>nope</body></html>'));
        self::assertSame([], SerpClient::parseBrave('{invalid'));
        self::assertSame([], SerpClient::parseBrave('{"error":{"code":403}}'));
    }
}

<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Keywords\KeywordExtractor;

final class KeywordExtractorTest extends TestCase
{
    private const HTML = <<<'HTML'
        <!doctype html><html><head>
        <title>Web Design Nairobi | Affordable Websites by Acme Studio</title>
        <meta name="description" content="Acme Studio builds affordable web design in Nairobi. E-commerce sites, SEO and maintenance for Kenyan businesses.">
        </head><body>
        <h1>Web Design in Nairobi</h1>
        <h2>E-commerce website packages</h2>
        <p>Our web design team in Nairobi builds fast, secure websites. Every website package includes SEO setup,
        M-Pesa integration and free SSL. Talk to our Nairobi web design team today about your e-commerce website.</p>
        <script>var tracking = "keyword stuffing here should be ignored";</script>
        <style>.x{color:red}</style>
        </body></html>
        HTML;

    /** @return list<string> */
    private static function keywords(array $r): array
    {
        return array_column($r['keywords'], 'keyword');
    }

    public function testExtractsWeightedKeywords(): void
    {
        $r = KeywordExtractor::extract(self::HTML);
        $kw = self::keywords($r);
        self::assertContains('web design', $kw);
        self::assertContains('nairobi', $kw);
        self::assertContains('web design nairobi', $kw);
        self::assertGreaterThan(30, $r['word_count']);
    }

    public function testTitleKeywordsScoreHighest(): void
    {
        $r = KeywordExtractor::extract(self::HTML);
        $top = $r['keywords'][0]['keyword'] ?? '';
        self::assertContains($top, ['web design', 'web design nairobi', 'web design in nairobi', 'design nairobi', 'nairobi'], 'top keyword should be a phrase, got: ' . $top);
    }

    public function testSourcesTracked(): void
    {
        $r = KeywordExtractor::extract(self::HTML);
        $byKw = array_column($r['keywords'], 'in', 'keyword');
        self::assertContains('title', $byKw['web design'] ?? []);
        self::assertContains('h1', $byKw['web design'] ?? []);
    }

    public function testStopwordsAndScriptsExcluded(): void
    {
        $r = KeywordExtractor::extract(self::HTML);
        $kw = self::keywords($r);
        self::assertNotContains('the', $kw);
        self::assertNotContains('and', $kw);
        self::assertNotContains('tracking', $kw, 'script content must not count');
        self::assertNotContains('keyword stuffing', $kw);
    }

    public function testEmptyAndBrokenHtml(): void
    {
        self::assertSame([], KeywordExtractor::extract('')['keywords']);
        self::assertSame(0, KeywordExtractor::extract('')['word_count']);
        $r = KeywordExtractor::extract('<p>Hello world</p>');
        self::assertContains('hello', self::keywords($r));
    }

    public function testLimitRespected(): void
    {
        $r = KeywordExtractor::extract(self::HTML, 5);
        self::assertCount(5, $r['keywords']);
    }
}

<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Collectors\ExtrasCollector;

final class RobotsParserTest extends TestCase
{
    /** @return array<string,mixed> */
    private static function parse(?string $body): array
    {
        $m = new \ReflectionMethod(ExtrasCollector::class, 'parseRobots');
        return $m->invoke(null, $body);
    }

    public function testMissingFile(): void
    {
        $r = self::parse(null);
        self::assertFalse($r['found']);
        self::assertFalse($r['blocks_all']);
        self::assertSame([], $r['sitemaps']);
        self::assertSame([], $r['blocked_bots']);
    }

    public function testBlocksAll(): void
    {
        $r = self::parse("User-agent: *\nDisallow: /\n");
        self::assertTrue($r['found']);
        self::assertTrue($r['blocks_all']);
    }

    public function testAllowOverridesBlocksAll(): void
    {
        $r = self::parse("User-agent: *\nDisallow: /\nAllow: /public\n");
        self::assertFalse($r['blocks_all']);
    }

    public function testPartialDisallowIsNotBlocksAll(): void
    {
        $r = self::parse("User-agent: *\nDisallow: /admin\nDisallow: /tmp\n");
        self::assertFalse($r['blocks_all']);
        self::assertSame([], $r['blocked_bots']);
    }

    public function testSitemapLines(): void
    {
        $r = self::parse("User-agent: *\nDisallow:\nSitemap: https://a.co.ke/sitemap.xml\nSitemap: https://a.co.ke/news.xml\n");
        self::assertSame(['https://a.co.ke/sitemap.xml', 'https://a.co.ke/news.xml'], $r['sitemaps']);
    }

    public function testBlockedBotDetected(): void
    {
        $r = self::parse("User-agent: *\nDisallow:\n\nUser-agent: GPTBot\nDisallow: /\n");
        self::assertFalse($r['blocks_all']);
        self::assertContains('gptbot', $r['blocked_bots']);
    }

    public function testBotWithAllowIsNotBlocked(): void
    {
        $r = self::parse("User-agent: ClaudeBot\nDisallow: /\nAllow: /\n");
        self::assertSame([], $r['blocked_bots']);
    }

    public function testBotPartialDisallowNotBlocked(): void
    {
        $r = self::parse("User-agent: GPTBot\nDisallow: /private\n");
        self::assertSame([], $r['blocked_bots']);
    }

    public function testCommentsAndCase(): void
    {
        $r = self::parse("# comment\nUSER-AGENT: GPTBot # inline\nDISALLOW: /\n");
        self::assertContains('gptbot', $r['blocked_bots']);
    }

    public function testCrlfAndGroupBoundaries(): void
    {
        $r = self::parse("User-agent: *\r\nDisallow:\r\n\r\nUser-agent: PerplexityBot\r\nUser-agent: Bytespider\r\nDisallow: /\r\n");
        self::assertContains('perplexitybot', $r['blocked_bots']);
        self::assertContains('bytespider', $r['blocked_bots']);
    }
}

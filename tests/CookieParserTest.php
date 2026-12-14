<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Collectors\HttpCollector;

final class CookieParserTest extends TestCase
{
    public function testFullFeaturedCookie(): void
    {
        $c = HttpCollector::parseCookie(
            'session=abc123; Path=/; Domain=.example.co.ke; Secure; HttpOnly; SameSite=Lax; Max-Age=3600',
            'https://example.co.ke/'
        );
        self::assertNotNull($c);
        self::assertSame('session', $c['name']);
        self::assertTrue($c['secure']);
        self::assertTrue($c['httponly']);
        self::assertSame('Lax', $c['samesite']);
        self::assertSame('.example.co.ke', $c['domain']);
        self::assertSame('/', $c['path']);
        self::assertTrue($c['persistent']);
        self::assertSame('https', $c['set_over']);
    }

    public function testBareCookie(): void
    {
        $c = HttpCollector::parseCookie('tracker=xyz', 'http://example.com/');
        self::assertSame('tracker', $c['name']);
        self::assertFalse($c['secure']);
        self::assertFalse($c['httponly']);
        self::assertNull($c['samesite']);
        self::assertNull($c['domain']);
        self::assertFalse($c['persistent']);
        self::assertSame('http', $c['set_over']);
    }

    public function testExpiresMarksPersistent(): void
    {
        $c = HttpCollector::parseCookie('a=b; expires=Wed, 01 Jan 2031 00:00:00 GMT', 'https://x.co.ke/');
        self::assertTrue($c['persistent']);
    }

    public function testSameSiteCaseNormalised(): void
    {
        $c = HttpCollector::parseCookie('a=b; samesite=none; secure', 'https://x.co.ke/');
        self::assertSame('None', $c['samesite']);
        self::assertTrue($c['secure']);
    }

    public function testInvalidReturnsNull(): void
    {
        self::assertNull(HttpCollector::parseCookie('', 'https://x.co.ke/'));
        self::assertNull(HttpCollector::parseCookie('no-equals-sign', 'https://x.co.ke/'));
    }
}

<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\InvalidTarget;
use SiteScanner\Scanner\Target;

final class TargetTest extends TestCase
{
    public function testParsesPlainDomain(): void
    {
        $t = Target::parse('albatechsolutions.co.ke');
        self::assertSame('albatechsolutions.co.ke', $t->host);
        self::assertSame('albatechsolutions.co.ke', $t->apex);
        self::assertTrue($t->isApex());
        self::assertSame('www.albatechsolutions.co.ke', $t->variant());
    }

    public function testWwwHostIsNotApex(): void
    {
        $t = Target::parse('www.example.com');
        self::assertSame('www.example.com', $t->host);
        self::assertSame('example.com', $t->apex);
        self::assertFalse($t->isApex());
        self::assertSame('example.com', $t->variant());
    }

    public function testSubdomainVariantIsNull(): void
    {
        $t = Target::parse('shop.example.co.ke');
        self::assertSame('example.co.ke', $t->apex);
        self::assertNull($t->variant());
    }

    public function testStripsSchemePathAndQuery(): void
    {
        $t = Target::parse('https://Example.COM/some/page?q=1#frag');
        self::assertSame('example.com', $t->host);
    }

    public function testStandardPortsAllowed(): void
    {
        self::assertSame('example.com', Target::parse('http://example.com:80/')->host);
        self::assertSame('example.com', Target::parse('https://example.com:443/')->host);
    }

    public function testUpperCaseAndTrailingDotNormalised(): void
    {
        self::assertSame('example.com', Target::parse('EXAMPLE.com.')->host);
    }

    #[DataProvider('rejectedInputs')]
    public function testRejectsInvalidTargets(string $input): void
    {
        $this->expectException(InvalidTarget::class);
        Target::parse($input);
    }

    /** @return iterable<string,array{string}> */
    public static function rejectedInputs(): iterable
    {
        yield 'empty' => [''];
        yield 'spaces only' => ['   '];
        yield 'ftp scheme' => ['ftp://example.com'];
        yield 'file scheme' => ['file:///etc/passwd'];
        yield 'credentials in url' => ['http://user:pass@example.com'];
        yield 'non-standard port' => ['http://example.com:8080'];
        yield 'ipv4 literal' => ['127.0.0.1'];
        yield 'public ipv4 still rejected' => ['93.184.216.34'];
        yield 'ipv6 literal' => ['[::1]'];
        yield 'single label' => ['localhost'];
        yield 'localhost domain' => ['app.localhost'];
        yield 'reserved local tld' => ['router.local'];
        yield 'reserved test tld' => ['site.test'];
        yield 'reserved internal tld' => ['wiki.internal'];
        yield 'numeric tld' => ['example.123'];
        yield 'space in name' => ['exa mple.com'];
        yield 'leading hyphen label' => ['-bad.com'];
        yield 'trailing hyphen label' => ['bad-.com'];
        yield 'empty label' => ['a..com'];
        yield 'over 253 chars' => [str_repeat('a', 250) . '.com'];
        yield 'over 2048 chars input' => ['https://' . str_repeat('a', 2050) . '.com'];
    }

    public function testInternationalisedDomain(): void
    {
        if (!function_exists('idn_to_ascii')) {
            self::markTestSkipped('ext-intl not installed');
        }
        $t = Target::parse('münchen.de');
        self::assertStringStartsWith('xn--', explode('.', $t->host)[0]);
        self::assertStringEndsWith('.de', $t->host);
    }
}

<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Net\Domain;

final class DomainTest extends TestCase
{
    #[DataProvider('registrableCases')]
    public function testRegistrable(string $host, string $expected): void
    {
        self::assertSame($expected, Domain::registrable($host));
    }

    /** @return iterable<string,array{string,string}> */
    public static function registrableCases(): iterable
    {
        yield 'plain .com' => ['example.com', 'example.com'];
        yield 'subdomain .com' => ['blog.example.com', 'example.com'];
        yield 'deep subdomain' => ['a.b.c.example.com', 'example.com'];
        yield 'kenyan co.ke' => ['www.albatechsolutions.co.ke', 'albatechsolutions.co.ke'];
        yield 'kenyan or.ke' => ['mail.charity.or.ke', 'charity.or.ke'];
        yield 'kenyan ac.ke' => ['portal.uni.ac.ke', 'uni.ac.ke'];
        yield 'uk co.uk' => ['shop.example.co.uk', 'example.co.uk'];
        yield 'south africa co.za' => ['www.shop.co.za', 'shop.co.za'];
        yield 'nigeria com.ng' => ['bank.example.com.ng', 'example.com.ng'];
        yield 'tanzania co.tz' => ['app.site.co.tz', 'site.co.tz'];
        yield 'plain tld not multi-suffix' => ['sub.example.org', 'example.org'];
        yield 'two labels multi-suffix base' => ['example.co.ke', 'example.co.ke'];
    }

    #[DataProvider('sameSiteCases')]
    public function testSameSite(string $a, string $b, bool $expected): void
    {
        self::assertSame($expected, Domain::sameSite($a, $b));
    }

    /** @return iterable<string,array{string,string,bool}> */
    public static function sameSiteCases(): iterable
    {
        yield 'same host' => ['example.com', 'example.com', true];
        yield 'www vs apex' => ['www.example.com', 'example.com', true];
        yield 'subdomain vs apex' => ['blog.example.co.ke', 'example.co.ke', true];
        yield 'different domains' => ['one.co.ke', 'two.co.ke', false];
        yield 'look-alike tld' => ['example.com', 'example.co.uk', false];
        yield 'case insensitive' => ['EXAMPLE.com', 'example.com', true];
        yield 'evil suffix trick' => ['example.com.evil.com', 'example.com', false];
    }
}

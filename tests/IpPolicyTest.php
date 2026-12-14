<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Net\IpPolicy;

final class IpPolicyTest extends TestCase
{
    #[DataProvider('publicIps')]
    public function testPublicIpsAllowed(string $ip): void
    {
        self::assertTrue(IpPolicy::isPublic($ip), $ip . ' should be public');
    }

    /** @return iterable<string,array{string}> */
    public static function publicIps(): iterable
    {
        yield 'google dns' => ['8.8.8.8'];
        yield 'cloudflare dns' => ['1.1.1.1'];
        yield 'typical hosting v4' => ['102.208.231.20'];
        yield 'just above 10/8' => ['11.0.0.1'];
        yield 'just below 172.16/12' => ['172.15.255.255'];
        yield 'just above 172.31/12' => ['172.32.0.1'];
        yield 'just below 192.168/16' => ['192.167.1.1'];
        yield 'just above 100.64/10' => ['100.128.0.1'];
        yield 'public v6' => ['2606:4700:4700::1111'];
        yield 'v6 global unicast' => ['2a00:1450:4001::1'];
    }

    #[DataProvider('blockedIps')]
    public function testBlockedIps(string $ip): void
    {
        self::assertFalse(IpPolicy::isPublic($ip), $ip . ' should be blocked');
    }

    /** @return iterable<string,array{string}> */
    public static function blockedIps(): iterable
    {
        yield 'this host' => ['0.0.0.0'];
        yield 'rfc1918 a' => ['10.0.0.1'];
        yield 'rfc1918 a edge' => ['10.255.255.255'];
        yield 'cgnat' => ['100.64.0.1'];
        yield 'loopback' => ['127.0.0.1'];
        yield 'loopback edge' => ['127.255.255.254'];
        yield 'link local / cloud metadata' => ['169.254.169.254'];
        yield 'rfc1918 b low' => ['172.16.0.1'];
        yield 'rfc1918 b high' => ['172.31.255.255'];
        yield 'rfc1918 c' => ['192.168.1.1'];
        yield 'rfc1918 c edge' => ['192.168.255.255'];
        yield 'test-net-1' => ['192.0.2.1'];
        yield 'benchmarking' => ['198.18.0.1'];
        yield 'test-net-2' => ['198.51.100.1'];
        yield 'test-net-3' => ['203.0.113.1'];
        yield 'multicast' => ['224.0.0.1'];
        yield 'reserved' => ['240.0.0.1'];
        yield 'broadcast' => ['255.255.255.255'];
        yield 'v6 loopback' => ['::1'];
        yield 'v6 unspecified' => ['::'];
        yield 'v6 link local' => ['fe80::1'];
        yield 'v6 unique local fc' => ['fc00::1'];
        yield 'v6 unique local fd' => ['fd12:3456::1'];
        yield 'v6 multicast' => ['ff02::1'];
        yield 'v4 mapped private' => ['::ffff:10.0.0.1'];
        yield 'v6 documentation' => ['2001:db8::1'];
        yield 'teredo' => ['2001::1'];
        yield 'not an ip' => ['not-an-ip'];
        yield 'empty' => [''];
        yield 'octet overflow' => ['999.1.1.1'];
    }

    public function testInCidrBoundaries(): void
    {
        self::assertTrue(IpPolicy::inCidr(inet_pton('10.0.0.5'), '10.0.0.0/8'));
        self::assertFalse(IpPolicy::inCidr(inet_pton('10.1.0.5'), '10.0.0.0/16'));
        self::assertTrue(IpPolicy::inCidr(inet_pton('192.168.1.100'), '192.168.1.0/25'));
        self::assertFalse(IpPolicy::inCidr(inet_pton('192.168.1.200'), '192.168.1.0/25'));
        self::assertTrue(IpPolicy::inCidr(inet_pton('8.8.8.8'), '8.8.8.8/32'));
        self::assertFalse(IpPolicy::inCidr(inet_pton('8.8.8.9'), '8.8.8.8/32'));
        self::assertTrue(IpPolicy::inCidr(inet_pton('8.8.8.8'), '0.0.0.0/0'));
        // v4 address can never match a v6 range and vice versa
        self::assertFalse(IpPolicy::inCidr(inet_pton('10.0.0.1'), '::1/128'));
        self::assertFalse(IpPolicy::inCidr(inet_pton('::1'), '10.0.0.0/8'));
    }
}

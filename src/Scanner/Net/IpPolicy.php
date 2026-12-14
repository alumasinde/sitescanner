<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Net;

use SiteScanner\Support\Config;

/**
 * SSRF guard: only public unicast addresses may be contacted.
 */
final class IpPolicy
{
    private const BLOCKED_V4 = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
        '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16',
        '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
        '255.255.255.255/32',
    ];

    private const BLOCKED_V6 = [
        '::/128', '::1/128', '::ffff:0:0/96', '64:ff9b::/96', '64:ff9b:1::/48', '100::/64',
        '2001::/32', '2001:db8::/32', '2002::/16', 'fc00::/7', 'fe80::/10', 'fec0::/10', 'ff00::/8',
        'fd00:ec2::254/128',
    ];

    /** @var list<string>|null */
    private static ?array $extra = null;

    public static function isPublic(string $ip): bool
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return false;
        }
        $list = strlen($bin) === 4 ? self::BLOCKED_V4 : self::BLOCKED_V6;
        foreach (array_merge($list, self::extra()) as $cidr) {
            if (self::inCidr($bin, $cidr)) {
                return false;
            }
        }
        return true;
    }

    public static function inCidr(string $ipBin, string $cidr): bool
    {
        [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
        $netBin = @inet_pton((string) $net);
        if ($netBin === false || strlen($netBin) !== strlen($ipBin)) {
            return false;
        }
        $bits = $bits === null ? strlen($ipBin) * 8 : (int) $bits;
        $fullBytes = intdiv($bits, 8);
        if (strncmp($ipBin, $netBin, $fullBytes) !== 0) {
            return false;
        }
        $rem = $bits % 8;
        if ($rem === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $rem)) & 0xFF;
        return (ord($ipBin[$fullBytes]) & $mask) === (ord($netBin[$fullBytes]) & $mask);
    }

    /** Extra ranges (e.g. your own hosting network) from BLOCKED_CIDRS in .env. */
    private static function extra(): array
    {
        if (self::$extra === null) {
            self::$extra = array_values(array_filter(array_map('trim', explode(',', Config::str('BLOCKED_CIDRS')))));
        }
        return self::$extra;
    }
}

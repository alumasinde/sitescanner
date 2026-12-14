<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Net;

/**
 * Registrable-domain helper. Covers the multi-label public suffixes we are
 * most likely to see (Kenya and the region first); otherwise falls back to
 * the last two labels.
 */
final class Domain
{
    private const MULTI_SUFFIXES = [
        // Kenya
        'co.ke', 'or.ke', 'ac.ke', 'go.ke', 'ne.ke', 'me.ke', 'sc.ke', 'mobi.ke', 'info.ke',
        // East Africa
        'co.tz', 'or.tz', 'go.tz', 'ac.tz', 'ne.tz', 'co.ug', 'or.ug', 'go.ug', 'ac.ug', 'ne.ug',
        'co.rw', 'gov.rw', 'ac.rw', 'org.rw', 'com.et', 'gov.et', 'edu.et', 'org.et',
        // Africa
        'co.za', 'org.za', 'gov.za', 'ac.za', 'net.za', 'web.za', 'com.ng', 'org.ng', 'gov.ng',
        'edu.ng', 'net.ng', 'com.gh', 'org.gh', 'gov.gh', 'edu.gh', 'com.eg', 'co.zw', 'co.zm',
        'co.mw', 'co.bw', 'co.ls', 'co.sz', 'com.na',
        // Elsewhere
        'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk',
        'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'co.nz', 'org.nz', 'net.nz',
        'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'co.jp', 'ne.jp', 'or.jp', 'ac.jp',
        'com.br', 'net.br', 'org.br', 'gov.br', 'com.cn', 'net.cn', 'org.cn', 'gov.cn',
        'com.mx', 'com.ar', 'com.co', 'com.tr', 'com.sg', 'com.my', 'com.ph', 'com.pk',
        'co.id', 'co.il', 'co.kr', 'com.hk', 'com.tw', 'com.sa', 'com.qa', 'co.ae',
    ];

    public static function registrable(string $host): string
    {
        $labels = explode('.', $host);
        $n = count($labels);
        if ($n <= 2) {
            return $host;
        }
        $lastTwo = $labels[$n - 2] . '.' . $labels[$n - 1];
        if (in_array($lastTwo, self::MULTI_SUFFIXES, true)) {
            return implode('.', array_slice($labels, -3));
        }
        return $lastTwo;
    }

    public static function sameSite(string $a, string $b): bool
    {
        return self::registrable(strtolower($a)) === self::registrable(strtolower($b));
    }
}

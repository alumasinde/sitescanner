<?php

declare(strict_types=1);

namespace SiteScanner\Support;

/**
 * Fixed-window rate limiter stored in MySQL (works on shared hosting, no Redis).
 */
final class RateLimiter
{
    /**
     * Records a hit and reports whether it is still within the limit.
     */
    public static function hit(string $bucket, int $limit, int $windowSeconds): bool
    {
        if ($limit <= 0) {
            return true;
        }
        $window = intdiv(time(), $windowSeconds) * $windowSeconds;
        Database::run(
            'INSERT INTO rate_limits (bucket, window_start, hits) VALUES (?, ?, 1)
             ON DUPLICATE KEY UPDATE hits = hits + 1',
            [substr($bucket, 0, 120), $window]
        );
        $row = Database::one('SELECT hits FROM rate_limits WHERE bucket = ? AND window_start = ?', [substr($bucket, 0, 120), $window]);
        return $row !== null && (int) $row['hits'] <= $limit;
    }

    /** Seconds until the current window resets. */
    public static function retryAfter(int $windowSeconds): int
    {
        return $windowSeconds - (time() % $windowSeconds);
    }
}

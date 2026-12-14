<?php

declare(strict_types=1);

namespace SiteScanner\Support;

use Dotenv\Dotenv;

/**
 * Reads settings from .env (via phpdotenv) or the real environment.
 */
final class Config
{
    private static string $root = '';

    public static function boot(string $root): void
    {
        self::$root = rtrim($root, '/\\');
        if (is_file(self::$root . '/.env')) {
            Dotenv::createImmutable(self::$root)->safeLoad();
        }
        date_default_timezone_set('UTC');
    }

    public static function root(string $path = ''): string
    {
        return self::$root . ($path !== '' ? '/' . ltrim($path, '/') : '');
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        $value = $_ENV[$key] ?? $_SERVER[$key] ?? getenv($key);
        if ($value === false || $value === null || $value === '') {
            return $default;
        }
        return $value;
    }

    public static function str(string $key, string $default = ''): string
    {
        return (string) self::get($key, $default);
    }

    public static function int(string $key, int $default = 0): int
    {
        $v = self::get($key);
        return is_numeric($v) ? (int) $v : $default;
    }

    public static function bool(string $key, bool $default = false): bool
    {
        $v = self::get($key);
        if ($v === null) {
            return $default;
        }
        return in_array(strtolower((string) $v), ['1', 'true', 'yes', 'on'], true);
    }

    public static function isDebug(): bool
    {
        return self::bool('APP_DEBUG');
    }

    public static function appKey(): string
    {
        $key = self::str('APP_KEY');
        if (strlen($key) < 32) {
            throw new \RuntimeException('APP_KEY must be set in .env (at least 32 random characters).');
        }
        return $key;
    }
}

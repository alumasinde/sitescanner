<?php

declare(strict_types=1);

namespace SiteScanner\Support;

/**
 * Admin-editable settings stored in the `settings` table. A value saved in the
 * database wins; the .env variable of the same name is the fallback, so a fresh
 * install (or a missing table/DB outage) still behaves sanely.
 */
final class Settings
{
    /** @var array<string,string>|null */
    private static ?array $cache = null;

    public static function get(string $key): string
    {
        self::load();
        $value = trim(self::$cache[$key] ?? '');
        return $value !== '' ? $value : Config::str($key);
    }

    public static function set(string $key, string $value): void
    {
        $key = trim($key);
        if ($key === '') {
            return;
        }
        $value = trim($value);
        if ($value === '') {
            Database::run('DELETE FROM settings WHERE k = ?', [$key]);
        } else {
            Database::run(
                'INSERT INTO settings (k, v, updated_at) VALUES (?, ?, UTC_TIMESTAMP())
                 ON DUPLICATE KEY UPDATE v = VALUES(v), updated_at = VALUES(updated_at)',
                [$key, mb_substr($value, 0, 2000)]
            );
        }
        self::load(true);
    }

    /** @return array<string,string> */
    public static function all(): array
    {
        self::load();
        return self::$cache;
    }

    private static function load(bool $fresh = false): void
    {
        if (self::$cache !== null && !$fresh) {
            return;
        }
        try {
            $rows = Database::all('SELECT k, v FROM settings');
        } catch (\Throwable) {
            // Table missing (pre-migration) or DB down: env values still apply.
            $rows = [];
        }
        self::$cache = [];
        foreach ($rows as $row) {
            self::$cache[(string) $row['k']] = (string) $row['v'];
        }
    }
}

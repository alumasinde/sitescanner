<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PDO;
use PHPUnit\Framework\TestCase;
use SiteScanner\Database\Migrator;
use SiteScanner\Support\Config;
use SiteScanner\Support\Database;
use SiteScanner\Support\Ulid;

/**
 * Runs the real migrations against a throwaway database.
 * Skipped automatically when no MySQL server is reachable with the
 * configured credentials, so the suite still runs on machines without a DB.
 */
final class MigrationTest extends TestCase
{
    private ?PDO $server = null;
    private string $db = '';

    protected function setUp(): void
    {
        if (!extension_loaded('pdo_mysql')) {
            self::markTestSkipped('pdo_mysql extension not loaded');
        }
        $dsn = sprintf('mysql:host=%s;port=%d;charset=utf8mb4', Config::str('DB_HOST', '127.0.0.1'), Config::int('DB_PORT', 3306));
        try {
            $this->server = new PDO($dsn, Config::str('DB_USERNAME', 'root'), Config::str('DB_PASSWORD'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
            $this->server->query('SELECT 1');
        } catch (\Throwable) {
            self::markTestSkipped('No MySQL server reachable with the configured credentials');
        }
        $this->db = 'sitescanner_test_' . strtolower(substr(Ulid::generate(), 0, 8));
        $this->server->exec("CREATE DATABASE `{$this->db}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
        $_ENV['DB_DATABASE'] = $_SERVER['DB_DATABASE'] = $this->db;
        putenv('DB_DATABASE=' . $this->db);
        $this->resetPdo();
    }

    protected function tearDown(): void
    {
        try {
            $this->server?->exec("DROP DATABASE IF EXISTS `{$this->db}`");
        } catch (\Throwable) {
        }
        unset($_ENV['DB_DATABASE'], $_SERVER['DB_DATABASE']);
        putenv('DB_DATABASE');
        $this->resetPdo();
    }

    private function resetPdo(): void
    {
        $prop = new \ReflectionProperty(Database::class, 'pdo');
        $prop->setValue(null, null);
    }

    /** @return list<string> */
    private function tables(): array
    {
        return array_map(static fn (array $r) => (string) array_values($r)[0], Database::all('SHOW TABLES'));
    }

    public function testFullMigrationCycle(): void
    {
        $m = Migrator::default();
        $files = $m->files();
        self::assertNotEmpty($files);

        // Migrate: every file runs once.
        self::assertSame($files, $m->migrate());
        self::assertSame([], $m->pending());
        $ran = $m->ran();
        self::assertCount(count($files), $ran);
        foreach (['scans', 'scan_steps', 'leads', 'rate_limits', 'blocklist', 'migrations'] as $table) {
            self::assertContains($table, $this->tables());
        }

        // Idempotent: a second run does nothing.
        self::assertSame([], $m->migrate());
        self::assertContains('ran', array_column($m->status(), 'status'));

        // Roll back the whole batch: app tables are dropped.
        $down = $m->rollback();
        self::assertCount(count($files), $down);
        self::assertSame($files, $m->pending());
        foreach (['scans', 'leads', 'rate_limits'] as $table) {
            self::assertNotContains($table, $this->tables());
        }

        // And everything can be applied again.
        self::assertSame($files, $m->migrate());
        self::assertContains('scans', $this->tables());
    }
}

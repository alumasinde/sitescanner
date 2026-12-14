<?php

declare(strict_types=1);

namespace SiteScanner\Database;

use PDO;
use SiteScanner\Support\Config;
use SiteScanner\Support\Database;

/**
 * Runs database/migrations/NNNN_name.php files in order and records them in `migrations`.
 *
 *   migrate   run every pending migration (new batch). Safe to run again: done ones are skipped.
 *   rollback  undo the last batch (or the last N migrations with $steps)
 *   reset     undo everything
 *   refresh   reset + migrate
 *   status    list ran / pending
 */
final class Migrator
{
    /** @var callable(string):void */
    private $log;

    public function __construct(private readonly string $dir, ?callable $log = null)
    {
        $this->log = $log ?? static function (string $line): void {
        };
    }

    public static function default(?callable $log = null): self
    {
        return new self(Config::root('database/migrations'), $log);
    }

    /** Creates the database named in .env if it does not exist yet. */
    public static function ensureDatabase(): bool
    {
        $name = Config::str('DB_DATABASE', 'sitescanner');
        if (!preg_match('/^[A-Za-z0-9_$-]{1,64}$/', $name)) {
            throw new \RuntimeException('DB_DATABASE contains unsupported characters.');
        }
        $dsn = sprintf('mysql:host=%s;port=%d;charset=utf8mb4', Config::str('DB_HOST', '127.0.0.1'), Config::int('DB_PORT', 3306));
        $pdo = new PDO($dsn, Config::str('DB_USERNAME', 'root'), Config::str('DB_PASSWORD'), [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $exists = $pdo->query('SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = ' . $pdo->quote($name))->fetchColumn();
        if ($exists !== false) {
            return false;
        }
        $pdo->exec("CREATE DATABASE `{$name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
        return true;
    }

    /** @return list<string> migration names (file names without .php), sorted */
    public function files(): array
    {
        $out = [];
        foreach (glob($this->dir . '/*.php') ?: [] as $file) {
            $name = basename($file, '.php');
            if (preg_match('/^\d{4}_[a-z0-9_]+$/', $name)) {
                $out[] = $name;
            }
        }
        sort($out, SORT_STRING);
        return $out;
    }

    /** @return array<string,array{batch:int,ran_at:string}> */
    public function ran(): array
    {
        $this->ensureTable();
        $rows = Database::all('SELECT migration, batch, ran_at FROM migrations ORDER BY migration');
        $out = [];
        foreach ($rows as $r) {
            $out[$r['migration']] = ['batch' => (int) $r['batch'], 'ran_at' => (string) $r['ran_at']];
        }
        return $out;
    }

    /** @return list<string> */
    public function pending(): array
    {
        $ran = $this->ran();
        return array_values(array_filter($this->files(), static fn ($m) => !isset($ran[$m])));
    }

    /** @return list<string> migrations that were run */
    public function migrate(): array
    {
        $pending = $this->pending();
        if ($pending === []) {
            ($this->log)('Nothing to migrate.');
            return [];
        }
        $batch = (int) (Database::one('SELECT COALESCE(MAX(batch), 0) AS b FROM migrations')['b'] ?? 0) + 1;
        $done = [];
        foreach ($pending as $name) {
            $t = microtime(true);
            $this->load($name)->up(Database::pdo());
            Database::run('INSERT INTO migrations (migration, batch, ran_at) VALUES (?, ?, UTC_TIMESTAMP())', [$name, $batch]);
            ($this->log)(sprintf('  UP    %s (%d ms)', $name, (microtime(true) - $t) * 1000));
            $done[] = $name;
        }
        ($this->log)(sprintf('Ran %d migration(s) in batch %d.', count($done), $batch));
        return $done;
    }

    /**
     * @param int $steps 0 = the whole last batch, N = the last N migrations
     * @return list<string>
     */
    public function rollback(int $steps = 0): array
    {
        $this->ensureTable();
        if ($steps > 0) {
            $rows = Database::all('SELECT migration FROM migrations ORDER BY migration DESC LIMIT ' . $steps);
        } else {
            $rows = Database::all('SELECT migration FROM migrations WHERE batch = (SELECT MAX(batch) FROM migrations) ORDER BY migration DESC');
        }
        return $this->down(array_column($rows, 'migration'));
    }

    /** @return list<string> */
    public function reset(): array
    {
        $this->ensureTable();
        return $this->down(array_column(Database::all('SELECT migration FROM migrations ORDER BY migration DESC'), 'migration'));
    }

    /** @param list<string> $names @return list<string> */
    private function down(array $names): array
    {
        if ($names === []) {
            ($this->log)('Nothing to roll back.');
            return [];
        }
        $files = $this->files();
        foreach ($names as $name) {
            $t = microtime(true);
            if (in_array($name, $files, true)) {
                $this->load($name)->down(Database::pdo());
            } else {
                ($this->log)("  WARN  {$name}: file missing, only removing its record");
            }
            Database::run('DELETE FROM migrations WHERE migration = ?', [$name]);
            ($this->log)(sprintf('  DOWN  %s (%d ms)', $name, (microtime(true) - $t) * 1000));
        }
        ($this->log)(sprintf('Rolled back %d migration(s).', count($names)));
        return $names;
    }

    /** @return list<array{migration:string,status:string,batch:?int,ran_at:?string}> */
    public function status(): array
    {
        $ran = $this->ran();
        $out = [];
        foreach ($this->files() as $m) {
            $out[] = ['migration' => $m, 'status' => isset($ran[$m]) ? 'ran' : 'pending', 'batch' => $ran[$m]['batch'] ?? null, 'ran_at' => $ran[$m]['ran_at'] ?? null];
            unset($ran[$m]);
        }
        foreach ($ran as $m => $info) {
            $out[] = ['migration' => $m, 'status' => 'missing file', 'batch' => $info['batch'], 'ran_at' => $info['ran_at']];
        }
        return $out;
    }

    private function load(string $name): Migration
    {
        $m = require $this->dir . '/' . $name . '.php';
        if (!$m instanceof Migration) {
            throw new \RuntimeException("{$name}.php must return an instance of " . Migration::class);
        }
        return $m;
    }

    private function ensureTable(): void
    {
        Database::pdo()->exec(
            'CREATE TABLE IF NOT EXISTS migrations (
                id INT UNSIGNED NOT NULL AUTO_INCREMENT,
                migration VARCHAR(190) NOT NULL,
                batch INT UNSIGNED NOT NULL,
                ran_at DATETIME NOT NULL,
                PRIMARY KEY (id),
                UNIQUE KEY uq_migrations_migration (migration)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
        );
    }
}

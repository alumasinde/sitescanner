<?php
/*
 * Database migrations.
 *
 *   php bin/migrate.php                 run pending migrations (same as "up"; safe to re-run)
 *   php bin/migrate.php status          show ran / pending
 *   php bin/migrate.php rollback        undo the last batch
 *   php bin/migrate.php rollback 2      undo the last 2 migrations
 *   php bin/migrate.php reset           undo everything
 *   php bin/migrate.php refresh         reset + migrate (wipes data!)
 *   php bin/migrate.php make add_notes_to_leads   create the next NNNN_ file
 *
 * Add --force to run reset/refresh when APP_DEBUG=false (production).
 */
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { exit; }
require dirname(__DIR__) . '/vendor/autoload.php';

use SiteScanner\Database\Migrator;
use SiteScanner\Support\Config;

Config::boot(dirname(__DIR__));
$args = array_values(array_filter(array_slice($argv, 1), static fn ($a) => !str_starts_with($a, '--')));
$force = in_array('--force', $argv, true);
$cmd = $args[0] ?? 'up';
$say = static function (string $line): void { fwrite(STDOUT, $line . PHP_EOL); };

try {
    if ($cmd === 'make') {
        $slug = strtolower(preg_replace('/[^a-z0-9]+/i', '_', $args[1] ?? '') ?? '');
        $slug = trim($slug, '_');
        if ($slug === '') { $say('Usage: php bin/migrate.php make <name>'); exit(1); }
        $files = Migrator::default()->files();
        $next = $files === [] ? 1 : ((int) substr(end($files), 0, 4)) + 1;
        $path = Config::root(sprintf('database/migrations/%04d_%s.php', $next, $slug));
        file_put_contents($path, "<?php\n\ndeclare(strict_types=1);\n\nuse SiteScanner\\Database\\Migration;\n\nreturn new class extends Migration {\n    public function up(PDO \$db): void\n    {\n        // e.g. if (!\$this->hasColumn(\$db, 'leads', 'notes')) { \$db->exec('ALTER TABLE leads ADD COLUMN notes TEXT NULL'); }\n    }\n\n    public function down(PDO \$db): void\n    {\n        // e.g. if (\$this->hasColumn(\$db, 'leads', 'notes')) { \$db->exec('ALTER TABLE leads DROP COLUMN notes'); }\n    }\n};\n");
        $say('Created ' . $path);
        exit(0);
    }

    if (in_array($cmd, ['up', 'migrate'], true) && Migrator::ensureDatabase()) {
        $say('Created database ' . Config::str('DB_DATABASE'));
    }
    $m = Migrator::default($say);
    $say('Database: ' . Config::str('DB_DATABASE') . ' @ ' . Config::str('DB_HOST') . ':' . Config::int('DB_PORT', 3306));

    if (in_array($cmd, ['reset', 'refresh'], true) && !Config::isDebug() && !$force) {
        $say("Refusing to {$cmd} with APP_DEBUG=false. This deletes data. Add --force if you really mean it.");
        exit(1);
    }

    switch ($cmd) {
        case 'up':
        case 'migrate':
            $m->migrate();
            break;
        case 'rollback':
        case 'down':
            $m->rollback((int) ($args[1] ?? 0));
            break;
        case 'reset':
            $m->reset();
            break;
        case 'refresh':
            $m->reset();
            $m->migrate();
            break;
        case 'status':
            foreach ($m->status() as $row) {
                $say(sprintf('  %-8s %-40s %s', strtoupper($row['status']), $row['migration'], $row['batch'] !== null ? "batch {$row['batch']} · {$row['ran_at']} UTC" : ''));
            }
            break;
        default:
            $say("Unknown command: {$cmd}");
            exit(1);
    }
} catch (Throwable $e) {
    fwrite(STDERR, 'Migration failed: ' . $e->getMessage() . PHP_EOL);
    exit(1);
}

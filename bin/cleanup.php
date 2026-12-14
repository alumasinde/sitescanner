<?php
// Cron (daily):  php /home/USER/sitescanner/bin/cleanup.php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { exit; }
require dirname(__DIR__) . '/vendor/autoload.php';

use SiteScanner\Support\Config;
use SiteScanner\Support\Database;

Config::boot(dirname(__DIR__));
$days = Config::int('SCAN_RETENTION_DAYS', 90);
$a = Database::run('DELETE FROM rate_limits WHERE window_start < ?', [time() - 86400])->rowCount();
$b = Database::run(
    'DELETE FROM scans WHERE created_at < UTC_TIMESTAMP() - INTERVAL ? DAY AND id NOT IN (SELECT scan_id FROM (SELECT DISTINCT scan_id FROM leads WHERE scan_id IS NOT NULL) l)',
    [$days]
)->rowCount();
// Raw observations are only needed until the report is built.
$c = Database::run("UPDATE scan_steps s JOIN scans x ON x.id = s.scan_id SET s.data = NULL WHERE x.status = 'done' AND x.created_at < UTC_TIMESTAMP() - INTERVAL 1 DAY AND s.data IS NOT NULL")->rowCount();
echo "Removed {$a} rate-limit rows, {$b} old scans; trimmed {$c} step payloads.\n";

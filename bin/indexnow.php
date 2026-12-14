<?php
// Tells Bing/Yandex & co to crawl the public URLs. Cron (daily):
//   php /home/USER/sitescanner/bin/indexnow.php
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { exit; }
require dirname(__DIR__) . '/vendor/autoload.php';

use SiteScanner\Support\Config;
use SiteScanner\Support\IndexNow;

Config::boot(dirname(__DIR__));
$result = IndexNow::submit();
echo $result['message'] . "\n";
exit($result['ok'] ? 0 : 1);

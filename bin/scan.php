<?php
// Run a scan from the command line without the database (great for testing on the server):
//   php bin/scan.php example.co.ke            → summary
//   php bin/scan.php example.co.ke --json     → full report JSON
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { exit; }
require dirname(__DIR__) . '/vendor/autoload.php';

use SiteScanner\Scanner\Collectors\DnsCollector;
use SiteScanner\Scanner\Collectors\ExtrasCollector;
use SiteScanner\Scanner\Collectors\HttpCollector;
use SiteScanner\Scanner\Collectors\TlsCollector;
use SiteScanner\Scanner\Net\Doh;
use SiteScanner\Scanner\Net\HttpClient;
use SiteScanner\Scanner\ReportBuilder;
use SiteScanner\Scanner\Target;
use SiteScanner\Support\Config;

Config::boot(dirname(__DIR__));
$input = $argv[1] ?? null;
if ($input === null) { fwrite(STDERR, "Usage: php bin/scan.php <domain> [--json]\n"); exit(1); }
$target = Target::parse($input);
$doh = new Doh();
$collectors = [new DnsCollector($doh), new TlsCollector($doh), new HttpCollector(new HttpClient($doh)), new ExtrasCollector(new HttpClient($doh))];
$obs = []; $errors = [];
foreach ($collectors as $c) {
    $t = microtime(true);
    try { $obs[$c->name()] = $c->collect($target); } catch (Throwable $e) { $obs[$c->name()] = null; $errors[$c->name()] = $e->getMessage(); }
    fprintf(STDERR, "  %-7s %5.1fs%s\n", $c->name(), microtime(true) - $t, isset($errors[$c->name()]) ? '  ERROR: ' . $errors[$c->name()] : '');
}
$report = ReportBuilder::build($target->host, $obs, $errors);
if (in_array('--json', $argv, true)) { echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), "\n"; exit; }
echo "\n{$target->host}: {$report['grade']} ({$report['score']}/100)\n{$report['summary']}\n\n";
foreach ($report['categories'] as $c) { printf("  %-22s %s\n", $c['label'], $c['score'] ?? '-'); }
echo "\n";
foreach ($report['findings'] as $f) {
    if ($f['status'] === 'pass') { continue; }
    printf("  [%-8s] %-14s %s%s\n", strtoupper($f['severity']), $f['id'], $f['title'], $f['evidence'] ? '  — ' . $f['evidence'][0] : '');
}
echo "\n  " . $report['counts']['pass'] . " checks passed\n";

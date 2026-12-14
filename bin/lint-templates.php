#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * Parses and compiles every Twig template. Exits non-zero on a syntax error.
 * Used by CI; also handy after editing templates: php bin/lint-templates.php
 */

use SiteScanner\Support\Config;
use SiteScanner\Support\View;

require dirname(__DIR__) . '/vendor/autoload.php';

Config::boot(dirname(__DIR__));

$dir = Config::root('templates');
$twig = View::twig();

$count = 0;
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS));
foreach ($it as $file) {
    /** @var SplFileInfo $file */
    if (!$file->isFile() || $file->getExtension() !== 'twig') {
        continue;
    }
    $name = str_replace('\\', '/', substr($file->getPathname(), strlen($dir) + 1));
    try {
        $twig->load($name);
    } catch (\Throwable $e) {
        fwrite(STDERR, "FAIL {$name}: {$e->getMessage()}\n");
        exit(1);
    }
    $count++;
    echo "OK   {$name}\n";
}

echo "Compiled {$count} template(s).\n";

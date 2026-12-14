<?php

declare(strict_types=1);

// Built-in dev server (php -S): let it serve real files such as /assets/app.css.
if (PHP_SAPI === 'cli-server' && is_file(__DIR__ . parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH))) {
    return false;
}

$root = dirname(__DIR__);
if (!is_file($root . '/vendor/autoload.php')) {
    http_response_code(500);
    exit('Dependencies missing: run "composer install" in ' . htmlspecialchars($root));
}
require $root . '/vendor/autoload.php';

SiteScanner\App::run($root);

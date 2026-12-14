<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

// Boots config from the project root so .env values (e.g. local DB credentials)
// are available, while real environment variables can still override them.
SiteScanner\Support\Config::boot(dirname(__DIR__));

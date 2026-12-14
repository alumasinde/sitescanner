<?php
// Usage: php bin/hash-password.php  → paste the output into ADMIN_PASSWORD_HASH in .env
if (PHP_SAPI !== 'cli') { exit; }
fwrite(STDOUT, 'Admin password: ');
if (DIRECTORY_SEPARATOR === '/') { system('stty -echo'); }
$pw = trim((string) fgets(STDIN));
if (DIRECTORY_SEPARATOR === '/') { system('stty echo'); }
fwrite(STDOUT, PHP_EOL);
if (strlen($pw) < 10) { fwrite(STDERR, "Use at least 10 characters.\n"); exit(1); }
$hash = password_hash($pw, PASSWORD_DEFAULT);
fwrite(STDOUT, "ADMIN_PASSWORD_HASH='" . $hash . "'" . PHP_EOL);

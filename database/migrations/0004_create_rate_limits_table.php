<?php

declare(strict_types=1);

use SiteScanner\Database\Migration;

return new class extends Migration {
    public function up(PDO $db): void
    {
        $db->exec(<<<'SQL'
            CREATE TABLE IF NOT EXISTS rate_limits (
                bucket        VARCHAR(120) NOT NULL,
                window_start  INT UNSIGNED NOT NULL,
                hits          INT UNSIGNED NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket, window_start)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function down(PDO $db): void
    {
        $db->exec('DROP TABLE IF EXISTS rate_limits');
    }
};

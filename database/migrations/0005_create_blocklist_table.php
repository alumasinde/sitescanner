<?php

declare(strict_types=1);

use SiteScanner\Database\Migration;

/** Domains whose owners asked not to be scanned (opt-out). */
return new class extends Migration {
    public function up(PDO $db): void
    {
        $db->exec(<<<'SQL'
            CREATE TABLE IF NOT EXISTS blocklist (
                host        VARCHAR(253) NOT NULL,
                reason      VARCHAR(255) NULL,
                created_at  DATETIME     NOT NULL,
                PRIMARY KEY (host)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function down(PDO $db): void
    {
        $db->exec('DROP TABLE IF EXISTS blocklist');
    }
};

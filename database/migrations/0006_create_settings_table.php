<?php

declare(strict_types=1);

use SiteScanner\Database\Migration;

/** Editable site settings (analytics IDs, search-console token, IndexNow key). */
return new class extends Migration {
    public function up(PDO $db): void
    {
        $db->exec(<<<'SQL'
            CREATE TABLE IF NOT EXISTS settings (
                k           VARCHAR(64)  NOT NULL,
                v           TEXT         NOT NULL,
                updated_at  DATETIME     NOT NULL,
                PRIMARY KEY (k)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function down(PDO $db): void
    {
        $db->exec('DROP TABLE IF EXISTS settings');
    }
};

<?php

declare(strict_types=1);

use SiteScanner\Database\Migration;

return new class extends Migration {
    public function up(PDO $db): void
    {
        $db->exec(<<<'SQL'
            CREATE TABLE IF NOT EXISTS leads (
                id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
                scan_id     CHAR(26)     NULL,
                host        VARCHAR(253) NULL,
                name        VARCHAR(120) NOT NULL,
                email       VARCHAR(190) NOT NULL,
                phone       VARCHAR(40)  NULL,
                message     TEXT         NULL,
                status      ENUM('new','contacted','won','lost') NOT NULL DEFAULT 'new',
                ip_hash     CHAR(32)     NOT NULL,
                created_at  DATETIME     NOT NULL,
                PRIMARY KEY (id),
                KEY idx_leads_created (created_at),
                KEY idx_leads_scan (scan_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function down(PDO $db): void
    {
        $db->exec('DROP TABLE IF EXISTS leads');
    }
};

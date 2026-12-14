<?php

declare(strict_types=1);

use SiteScanner\Database\Migration;

return new class extends Migration {
    public function up(PDO $db): void
    {
        $db->exec(<<<'SQL'
            CREATE TABLE IF NOT EXISTS scan_steps (
                scan_id      CHAR(26)     NOT NULL,
                collector    VARCHAR(20)  NOT NULL,
                status       ENUM('pending','running','done','failed') NOT NULL DEFAULT 'pending',
                data         LONGTEXT     NULL,
                error        VARCHAR(500) NULL,
                started_at   DATETIME     NULL,
                finished_at  DATETIME     NULL,
                duration_ms  INT UNSIGNED NULL,
                PRIMARY KEY (scan_id, collector),
                CONSTRAINT fk_steps_scan FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function down(PDO $db): void
    {
        $db->exec('DROP TABLE IF EXISTS scan_steps');
    }
};

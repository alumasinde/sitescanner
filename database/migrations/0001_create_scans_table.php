<?php

declare(strict_types=1);

use SiteScanner\Database\Migration;

return new class extends Migration {
    public function up(PDO $db): void
    {
        $db->exec(<<<'SQL'
            CREATE TABLE IF NOT EXISTS scans (
                id              CHAR(26)     NOT NULL,
                host            VARCHAR(253) NOT NULL,
                status          ENUM('running','finalizing','done','failed') NOT NULL DEFAULT 'running',
                score           TINYINT UNSIGNED NULL,
                grade           VARCHAR(2)   NULL,
                report          LONGTEXT     NULL,
                scoring_version VARCHAR(16)  NULL,
                ip_hash         CHAR(32)     NOT NULL,
                created_at      DATETIME     NOT NULL,
                finished_at     DATETIME     NULL,
                duration_ms     INT UNSIGNED NULL,
                PRIMARY KEY (id),
                KEY idx_scans_host_created (host, created_at),
                KEY idx_scans_created (created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
    }

    public function down(PDO $db): void
    {
        $db->exec('DROP TABLE IF EXISTS scans');
    }
};

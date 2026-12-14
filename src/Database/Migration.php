<?php

declare(strict_types=1);

namespace SiteScanner\Database;

use PDO;

/**
 * Base class for migrations in database/migrations/NNNN_name.php.
 *
 * Each file returns an anonymous subclass. up() and down() must be safe to re-run
 * (CREATE TABLE IF NOT EXISTS / DROP TABLE IF EXISTS / guarded ALTERs), because
 * MySQL DDL cannot be wrapped in a transaction.
 */
abstract class Migration
{
    abstract public function up(PDO $db): void;

    abstract public function down(PDO $db): void;

    /** Helper for guarded ALTERs: does a column exist? */
    protected function hasColumn(PDO $db, string $table, string $column): bool
    {
        $stmt = $db->prepare('SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?');
        $stmt->execute([$table, $column]);
        return (int) $stmt->fetchColumn() > 0;
    }

    /** Helper for guarded index changes. */
    protected function hasIndex(PDO $db, string $table, string $index): bool
    {
        $stmt = $db->prepare('SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = ?');
        $stmt->execute([$table, $index]);
        return (int) $stmt->fetchColumn() > 0;
    }
}

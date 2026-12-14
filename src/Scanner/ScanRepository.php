<?php

declare(strict_types=1);

namespace SiteScanner\Scanner;

use SiteScanner\Support\Database;

final class ScanRepository
{
    /** @param list<string> $collectors */
    public function create(string $id, string $host, string $ipHash, array $collectors): void
    {
        $pdo = Database::pdo();
        $pdo->beginTransaction();
        try {
            Database::run('INSERT INTO scans (id, host, status, ip_hash, created_at) VALUES (?, ?, \'running\', ?, UTC_TIMESTAMP())', [$id, $host, $ipHash]);
            foreach ($collectors as $c) {
                Database::run('INSERT INTO scan_steps (scan_id, collector, status) VALUES (?, ?, \'pending\')', [$id, $c]);
            }
            $pdo->commit();
        } catch (\Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    }

    /** @return array<string,mixed>|null */
    public function find(string $id): ?array
    {
        return Database::one('SELECT *, TIMESTAMPDIFF(SECOND, created_at, UTC_TIMESTAMP()) AS age_seconds FROM scans WHERE id = ?', [$id]);
    }

    /** A recent scan of the same host, reused to prevent hammering a site. */
    public function recentFor(string $host, int $seconds): ?array
    {
        return Database::one(
            "SELECT id, status FROM scans WHERE host = ? AND status <> 'failed'
             AND created_at > UTC_TIMESTAMP() - INTERVAL ? SECOND ORDER BY created_at DESC LIMIT 1",
            [$host, $seconds]
        );
    }

    /** @return list<array<string,mixed>> */
    public function steps(string $id): array
    {
        return Database::all(
            'SELECT collector, status, error, duration_ms,
                    TIMESTAMPDIFF(SECOND, started_at, UTC_TIMESTAMP()) AS running_for
             FROM scan_steps WHERE scan_id = ? ORDER BY collector',
            [$id]
        );
    }

    /** @return list<array<string,mixed>> */
    public function stepData(string $id): array
    {
        return Database::all('SELECT collector, status, data, error FROM scan_steps WHERE scan_id = ?', [$id]);
    }

    /** Atomically claims a pending step so each collector runs exactly once. */
    public function claimStep(string $id, string $collector): bool
    {
        return Database::run(
            "UPDATE scan_steps SET status = 'running', started_at = UTC_TIMESTAMP()
             WHERE scan_id = ? AND collector = ? AND status = 'pending'",
            [$id, $collector]
        )->rowCount() === 1;
    }

    public function finishStep(string $id, string $collector, ?array $data, ?string $error, int $ms): void
    {
        $json = $data === null ? null : json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        Database::run(
            'UPDATE scan_steps SET status = ?, data = ?, error = ?, finished_at = UTC_TIMESTAMP(), duration_ms = ?
             WHERE scan_id = ? AND collector = ?',
            [$error === null ? 'done' : 'failed', $json, $error === null ? null : mb_substr($error, 0, 500), $ms, $id, $collector]
        );
    }

    /** Steps stuck in "running" (the PHP process died) or never started are marked failed. */
    public function expireSteps(string $id, int $runningTimeout, bool $includePending): void
    {
        Database::run(
            "UPDATE scan_steps SET status = 'failed', error = 'Timed out', finished_at = UTC_TIMESTAMP()
             WHERE scan_id = ? AND ((status = 'pending' AND ? = 1)
                OR (status = 'running' AND started_at < UTC_TIMESTAMP() - INTERVAL ? SECOND))",
            [$id, $includePending ? 1 : 0, $runningTimeout]
        );
    }

    public function claimFinalize(string $id): bool
    {
        return Database::run("UPDATE scans SET status = 'finalizing' WHERE id = ? AND status = 'running'", [$id])->rowCount() === 1;
    }

    public function releaseFinalize(string $id): void
    {
        Database::run("UPDATE scans SET status = 'running' WHERE id = ? AND status = 'finalizing'", [$id]);
    }

    /** @param array<string,mixed> $report */
    public function complete(string $id, array $report): void
    {
        Database::run(
            "UPDATE scans SET status = 'done', score = ?, grade = ?, report = ?, scoring_version = ?,
                    finished_at = UTC_TIMESTAMP(), duration_ms = TIMESTAMPDIFF(MICROSECOND, created_at, UTC_TIMESTAMP(6)) DIV 1000
             WHERE id = ?",
            [$report['score'], $report['grade'], json_encode($report, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE), $report['scoring_version'], $id]
        );
    }

    public function isBlocked(string $host, string $apex): bool
    {
        return Database::one('SELECT host FROM blocklist WHERE host IN (?, ?) LIMIT 1', [$host, $apex]) !== null;
    }
}

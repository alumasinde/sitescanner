<?php

declare(strict_types=1);

namespace SiteScanner\Scanner;

use SiteScanner\Scanner\Collectors\Collector;
use SiteScanner\Scanner\Collectors\DnsCollector;
use SiteScanner\Scanner\Collectors\ExtrasCollector;
use SiteScanner\Scanner\Collectors\HttpCollector;
use SiteScanner\Scanner\Collectors\TlsCollector;
use SiteScanner\Scanner\Net\Doh;
use SiteScanner\Scanner\Net\HttpClient;
use SiteScanner\Scanner\Net\IpPolicy;
use SiteScanner\Support\Config;
use SiteScanner\Support\Ulid;

/**
 * Orchestrates a scan without background workers (shared-hosting friendly):
 *
 *   1. create()   validates the target and records the scan + one step per collector
 *   2. collect()  the browser calls this once per collector, in parallel; each runs once
 *   3. finalize() evaluates rules on the stored observations and saves the report
 *
 * If the browser goes away, get() finalises stale scans with whatever was collected.
 */
final class ScanService
{
    public const COLLECTORS = ['dns', 'tls', 'http', 'extras'];
    private const STEP_TIMEOUT = 75;
    private const SCAN_TIMEOUT = 120;

    public function __construct(private readonly ScanRepository $repo = new ScanRepository())
    {
    }

    /**
     * @return array{id:string,cached:bool}
     * @throws InvalidTarget
     */
    public function create(string $input, string $ipHash): array
    {
        $target = Target::parse($input);
        if ($this->repo->isBlocked($target->host, $target->apex)) {
            throw new InvalidTarget('The owner of this domain has asked us not to scan it.');
        }
        $cacheSeconds = Config::int('SCAN_CACHE_SECONDS', 600);
        if ($cacheSeconds > 0 && ($recent = $this->repo->recentFor($target->host, $cacheSeconds)) !== null) {
            return ['id' => $recent['id'], 'cached' => true];
        }

        $addr = (new Doh())->addresses($target->host);
        if ($addr['error'] !== null) {
            throw new InvalidTarget("We couldn't find {$target->host}. Check the spelling. (" . $addr['error'] . ')');
        }
        foreach ($addr['ips'] as $ip) {
            if (!IpPolicy::isPublic($ip)) {
                throw new InvalidTarget('That domain points to a private or reserved address and cannot be scanned.');
            }
        }

        $id = Ulid::generate();
        $this->repo->create($id, $target->host, $ipHash, self::COLLECTORS);
        return ['id' => $id, 'cached' => false];
    }

    /** @return array{collector:string,status:string,ms:?int,error:?string} */
    public function collect(string $id, string $collector): array
    {
        if (!in_array($collector, self::COLLECTORS, true)) {
            throw new \InvalidArgumentException('Unknown check.');
        }
        $scan = $this->repo->find($id);
        if ($scan === null) {
            throw new \OutOfBoundsException('Scan not found.');
        }
        if (!$this->repo->claimStep($id, $collector)) {
            foreach ($this->repo->steps($id) as $s) {
                if ($s['collector'] === $collector) {
                    return ['collector' => $collector, 'status' => $s['status'], 'ms' => $s['duration_ms'] !== null ? (int) $s['duration_ms'] : null, 'error' => $s['error']];
                }
            }
            return ['collector' => $collector, 'status' => 'failed', 'ms' => null, 'error' => 'Unavailable'];
        }

        @set_time_limit(self::STEP_TIMEOUT);
        ignore_user_abort(true);
        $start = hrtime(true);
        $data = null;
        $error = null;
        try {
            $target = Target::fromHost((string) $scan['host']);
            $data = $this->collector($collector)->collect($target);
        } catch (\Throwable $e) {
            $error = Config::isDebug() ? $e->getMessage() : 'This check could not be completed.';
            error_log('[sitescanner] collector ' . $collector . ' failed for ' . $scan['host'] . ': ' . $e->getMessage());
        }
        $ms = (int) round((hrtime(true) - $start) / 1e6);
        $this->repo->finishStep($id, $collector, $data, $error, $ms);
        return ['collector' => $collector, 'status' => $error === null ? 'done' : 'failed', 'ms' => $ms, 'error' => $error];
    }

    /** @return array<string,mixed> the scan view (status, steps, report) */
    public function finalize(string $id, bool $force = false): array
    {
        $scan = $this->repo->find($id);
        if ($scan === null) {
            throw new \OutOfBoundsException('Scan not found.');
        }
        if ($scan['status'] === 'done') {
            return $this->view($scan);
        }
        $stale = (int) $scan['age_seconds'] > self::SCAN_TIMEOUT;
        if ($stale || $force) {
            $this->repo->expireSteps($id, $stale ? 0 : self::STEP_TIMEOUT, true);
        } else {
            $this->repo->expireSteps($id, self::STEP_TIMEOUT + 15, false);
            foreach ($this->repo->steps($id) as $s) {
                if (in_array($s['status'], ['pending', 'running'], true)) {
                    return $this->view($scan); // still working
                }
            }
        }

        if (!$this->repo->claimFinalize($id)) {
            // Someone else is finalising; wait briefly for them.
            for ($i = 0; $i < 20; $i++) {
                usleep(250_000);
                $scan = $this->repo->find($id);
                if ($scan !== null && $scan['status'] === 'done') {
                    break;
                }
            }
            return $this->view($scan ?? []);
        }

        try {
            $obs = [];
            $errors = [];
            foreach ($this->repo->stepData($id) as $row) {
                $obs[$row['collector']] = $row['status'] === 'done' && $row['data'] !== null ? json_decode((string) $row['data'], true) : null;
                if ($row['status'] !== 'done') {
                    $errors[$row['collector']] = (string) ($row['error'] ?? 'Not completed');
                }
            }
            $report = ReportBuilder::build((string) $scan['host'], $obs, $errors);
            $this->repo->complete($id, $report);
        } catch (\Throwable $e) {
            $this->repo->releaseFinalize($id);
            throw $e;
        }
        return $this->view($this->repo->find($id) ?? []);
    }

    /** @return array<string,mixed>|null */
    public function get(string $id): ?array
    {
        $scan = $this->repo->find($id);
        if ($scan === null) {
            return null;
        }
        if ($scan['status'] !== 'done' && (int) $scan['age_seconds'] > self::SCAN_TIMEOUT) {
            return $this->finalize($id, true);
        }
        return $this->view($scan);
    }

    /** @param array<string,mixed> $scan @return array<string,mixed> */
    public function view(array $scan): array
    {
        if ($scan === []) {
            return ['status' => 'failed'];
        }
        $report = $scan['report'] !== null ? json_decode((string) $scan['report'], true) : null;
        return [
            'id' => $scan['id'],
            'host' => $scan['host'],
            'status' => $scan['status'] === 'finalizing' ? 'running' : $scan['status'],
            'created_at' => gmdate('c', strtotime((string) $scan['created_at'] . ' UTC')),
            'finished_at' => $scan['finished_at'] !== null ? gmdate('c', strtotime((string) $scan['finished_at'] . ' UTC')) : null,
            'duration_ms' => $scan['duration_ms'] !== null ? (int) $scan['duration_ms'] : null,
            'age_seconds' => (int) $scan['age_seconds'],
            'steps' => $scan['status'] === 'done' ? [] : array_map(static fn ($s) => [
                'collector' => $s['collector'],
                'status' => $s['status'],
                'ms' => $s['duration_ms'] !== null ? (int) $s['duration_ms'] : null,
            ], $this->repo->steps((string) $scan['id'])),
            'report' => $report,
        ];
    }

    private function collector(string $name): Collector
    {
        $doh = new Doh(Config::int('SCANNER_DNS_TIMEOUT', 5));
        return match ($name) {
            'dns' => new DnsCollector($doh),
            'tls' => new TlsCollector($doh),
            'http' => new HttpCollector(new HttpClient($doh)),
            'extras' => new ExtrasCollector(new HttpClient($doh)),
            default => throw new \InvalidArgumentException("Unknown collector: {$name}"),
        };
    }
}

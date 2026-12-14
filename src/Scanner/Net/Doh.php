<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Net;

use SiteScanner\Support\Config;

/**
 * DNS over HTTPS (JSON API). Works on shared hosting, runs queries in
 * parallel, and exposes the DNSSEC "AD" (authenticated data) flag.
 */
final class Doh
{
    public const TYPES = [
        'A' => 1, 'NS' => 2, 'CNAME' => 5, 'SOA' => 6, 'MX' => 15, 'TXT' => 16,
        'AAAA' => 28, 'DS' => 43, 'DNSKEY' => 48, 'CAA' => 257,
    ];

    private const ENDPOINTS = [
        'https://cloudflare-dns.com/dns-query',
        'https://dns.google/resolve',
    ];

    /** @var array<string,array<string,mixed>> */
    private array $cache = [];

    public function __construct(private readonly int $timeout = 5)
    {
    }

    /**
     * @param array<string,array{0:string,1:string}> $queries key => [name, type]
     * @return array<string,array{status:?int,ad:bool,answers:list<array{name:string,type:string,ttl:int,data:string}>,error:?string}>
     */
    public function resolveMany(array $queries): array
    {
        $results = [];
        $pending = [];
        foreach ($queries as $key => [$name, $type]) {
            $ck = strtolower($name) . '|' . $type;
            if (isset($this->cache[$ck])) {
                $results[$key] = $this->cache[$ck];
            } else {
                $pending[$key] = [$name, $type];
            }
        }
        foreach (self::ENDPOINTS as $endpoint) {
            if ($pending === []) {
                break;
            }
            foreach ($this->runBatch($endpoint, $pending) as $key => $res) {
                if ($res['error'] === null) {
                    $results[$key] = $res;
                    [$name, $type] = $pending[$key];
                    $this->cache[strtolower($name) . '|' . $type] = $res;
                    unset($pending[$key]);
                } else {
                    $results[$key] = $res;
                }
            }
        }
        // Last resort: the system resolver (no DNSSEC information).
        foreach ($pending as $key => [$name, $type]) {
            $results[$key] = $this->systemLookup($name, $type) ?? $results[$key];
        }
        return $results;
    }

    /** @return array{status:?int,ad:bool,answers:list<array{name:string,type:string,ttl:int,data:string}>,error:?string} */
    public function resolve(string $name, string $type): array
    {
        return $this->resolveMany(['q' => [$name, $type]])['q'];
    }

    /**
     * Public IP addresses for a host, or an error string.
     * @return array{ips:list<string>,error:?string,cname:?string}
     */
    public function addresses(string $host): array
    {
        $r = $this->resolveMany(['a' => [$host, 'A'], 'aaaa' => [$host, 'AAAA']]);
        $ips = [];
        $cname = null;
        foreach (['a' => 'A', 'aaaa' => 'AAAA'] as $k => $type) {
            foreach ($r[$k]['answers'] as $ans) {
                if ($ans['type'] === $type) {
                    $ips[] = $ans['data'];
                } elseif ($ans['type'] === 'CNAME' && $cname === null) {
                    $cname = rtrim($ans['data'], '.');
                }
            }
        }
        $ips = array_values(array_unique($ips));
        if ($ips === []) {
            $status = $r['a']['status'];
            $err = $status === 3 ? 'Domain does not exist (NXDOMAIN)' : ($r['a']['error'] ?? 'No IP address found for this host');
            return ['ips' => [], 'error' => $err, 'cname' => $cname];
        }
        return ['ips' => $ips, 'error' => null, 'cname' => $cname];
    }

    /**
     * @param array<string,array{0:string,1:string}> $queries
     * @return array<string,array{status:?int,ad:bool,answers:list<array{name:string,type:string,ttl:int,data:string}>,error:?string}>
     */
    private function runBatch(string $endpoint, array $queries): array
    {
        $mh = curl_multi_init();
        $handles = [];
        foreach ($queries as $key => [$name, $type]) {
            $url = $endpoint . '?' . http_build_query(['name' => $name, 'type' => $type, 'do' => '1']);
            $ch = curl_init($url);
            $opts = [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_HTTPHEADER => ['Accept: application/dns-json'],
                CURLOPT_CONNECTTIMEOUT => $this->timeout,
                CURLOPT_TIMEOUT => $this->timeout + 2,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_USERAGENT => 'AlbaTechSiteScanner-DoH/1.0',
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
            ];
            $ca = Config::str('CA_BUNDLE');
            if ($ca !== '' && is_file($ca)) {
                $opts[CURLOPT_CAINFO] = $ca;
            }
            curl_setopt_array($ch, $opts);
            curl_multi_add_handle($mh, $ch);
            $handles[$key] = $ch;
        }
        do {
            $status = curl_multi_exec($mh, $running);
            if ($running) {
                curl_multi_select($mh, 0.5);
            }
        } while ($running && $status === CURLM_OK);

        $out = [];
        foreach ($handles as $key => $ch) {
            $body = curl_multi_getcontent($ch);
            $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $err = curl_error($ch);
            curl_multi_remove_handle($mh, $ch);
            curl_close($ch);
            $data = is_string($body) ? json_decode($body, true) : null;
            if ($code !== 200 || !is_array($data) || !array_key_exists('Status', $data)) {
                $out[$key] = ['status' => null, 'ad' => false, 'answers' => [], 'error' => $err !== '' ? $err : "DoH HTTP {$code}"];
                continue;
            }
            $answers = [];
            foreach ($data['Answer'] ?? [] as $a) {
                $typeName = array_search((int) ($a['type'] ?? 0), self::TYPES, true);
                $answers[] = [
                    'name' => rtrim((string) ($a['name'] ?? ''), '.'),
                    'type' => $typeName === false ? (string) ($a['type'] ?? '?') : $typeName,
                    'ttl' => (int) ($a['TTL'] ?? 0),
                    'data' => self::cleanData($typeName ?: '', (string) ($a['data'] ?? '')),
                ];
            }
            $out[$key] = ['status' => (int) $data['Status'], 'ad' => (bool) ($data['AD'] ?? false), 'answers' => $answers, 'error' => null];
        }
        curl_multi_close($mh);
        return $out;
    }

    private static function cleanData(string $type, string $data): string
    {
        if ($type === 'TXT') {
            if (preg_match_all('/"((?:[^"\\\\]|\\\\.)*)"/', $data, $m) && $m[1] !== []) {
                return implode('', array_map('stripcslashes', $m[1]));
            }
            return trim($data, '"');
        }
        if (in_array($type, ['CNAME', 'NS'], true)) {
            return rtrim($data, '.');
        }
        if ($type === 'MX') {
            return rtrim($data, '.');
        }
        return $data;
    }

    /** @return array{status:?int,ad:bool,answers:list<array{name:string,type:string,ttl:int,data:string}>,error:?string}|null */
    private function systemLookup(string $name, string $type): ?array
    {
        $map = ['A' => DNS_A, 'AAAA' => DNS_AAAA, 'CNAME' => DNS_CNAME, 'MX' => DNS_MX, 'TXT' => DNS_TXT, 'NS' => DNS_NS, 'SOA' => DNS_SOA];
        if (defined('DNS_CAA')) {
            $map['CAA'] = DNS_CAA;
        }
        if (!isset($map[$type])) {
            return null;
        }
        $records = @dns_get_record($name, $map[$type]);
        if ($records === false) {
            return null;
        }
        $answers = [];
        foreach ($records as $r) {
            $data = match ($r['type'] ?? '') {
                'A' => $r['ip'] ?? '',
                'AAAA' => $r['ipv6'] ?? '',
                'CNAME', 'NS' => $r['target'] ?? '',
                'MX' => ($r['pri'] ?? 0) . ' ' . ($r['target'] ?? ''),
                'TXT' => isset($r['entries']) ? implode('', $r['entries']) : ($r['txt'] ?? ''),
                'CAA' => ($r['flags'] ?? 0) . ' ' . ($r['tag'] ?? '') . ' "' . ($r['value'] ?? '') . '"',
                'SOA' => ($r['mname'] ?? '') . ' ' . ($r['rname'] ?? ''),
                default => '',
            };
            $answers[] = ['name' => (string) ($r['host'] ?? $name), 'type' => (string) ($r['type'] ?? $type), 'ttl' => (int) ($r['ttl'] ?? 0), 'data' => (string) $data];
        }
        return ['status' => 0, 'ad' => false, 'answers' => $answers, 'error' => null];
    }
}

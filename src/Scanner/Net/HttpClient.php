<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Net;

use SiteScanner\Scanner\InvalidTarget;
use SiteScanner\Scanner\Target;
use SiteScanner\Support\Config;

/**
 * SSRF-safe HTTP client.
 *
 * - Every hostname is resolved by us, every address must be public, and cURL is
 *   pinned to that address (CURLOPT_RESOLVE), so DNS rebinding cannot redirect it.
 * - Redirects are followed manually, one hop at a time, with the same checks.
 * - Only http/https on ports 80/443. No proxies, no cookies, no credentials.
 * - Bodies are capped after decompression (gzip-bomb safe).
 * - Many request chains run in parallel (curl_multi), hop by hop.
 */
final class HttpClient
{
    /** @var array<string,array{ips:list<string>,pin:?string,error:?string}> */
    private array $dns = [];

    private string $userAgent;
    private int $connectTimeout;
    private int $timeout;
    private bool $allowEnvProxy;

    public function __construct(private readonly Doh $doh)
    {
        $this->userAgent = Config::str(
            'SCANNER_USER_AGENT',
            'AlbaTechSiteScanner/1.0 (+' . rtrim(Config::str('APP_URL', 'https://albatechsolutions.co.ke'), '/') . '/about)'
        );
        $this->connectTimeout = Config::int('SCANNER_CONNECT_TIMEOUT', 5);
        $this->timeout = Config::int('SCANNER_REQUEST_TIMEOUT', 10);
        // Development only: lets the scanner work behind an outbound proxy. Disables IP pinning.
        $this->allowEnvProxy = Config::bool('SCANNER_ALLOW_ENV_PROXY');
    }

    /**
     * @param array<string,array{url:string,method?:string,headers?:list<string>,maxBytes?:int,maxHops?:int}> $requests
     * @return array<string,array{hops:list<array<string,mixed>>,final:?array<string,mixed>,error:?string}>
     */
    public function chains(array $requests): array
    {
        $state = [];
        foreach ($requests as $key => $req) {
            $state[$key] = [
                'req' => $req + ['method' => 'GET', 'headers' => [], 'maxBytes' => 2_000_000, 'maxHops' => 10],
                'next' => $req['url'],
                'hops' => [],
                'error' => null,
                'done' => false,
            ];
        }

        for ($round = 0; $round <= 10; $round++) {
            $active = array_filter($state, static fn (array $s) => !$s['done']);
            if ($active === []) {
                break;
            }
            // Validate and resolve every host needed for this round, in one DNS batch.
            $toResolve = [];
            foreach ($active as $key => $s) {
                $check = $this->checkUrl($s['next']);
                if (is_string($check)) {
                    $state[$key]['error'] = $check;
                    $state[$key]['done'] = true;
                    continue;
                }
                if (!isset($this->dns[$check['host']])) {
                    $toResolve[$check['host']] = true;
                }
            }
            $this->resolveHosts(array_keys($toResolve));

            $batch = [];
            foreach ($state as $key => $s) {
                if ($s['done']) {
                    continue;
                }
                $host = strtolower((string) parse_url($s['next'], PHP_URL_HOST));
                $dns = $this->dns[$host] ?? ['ips' => [], 'pin' => null, 'error' => 'DNS lookup failed'];
                if ($dns['error'] !== null) {
                    $state[$key]['error'] = $dns['error'];
                    $state[$key]['done'] = true;
                    continue;
                }
                $batch[$key] = ['url' => $s['next'], 'pin' => $dns['pin'], 'req' => $s['req']];
            }
            if ($batch === []) {
                continue;
            }

            foreach ($this->execute($batch) as $key => $resp) {
                $state[$key]['hops'][] = $resp;
                if ($resp['error'] !== null) {
                    $state[$key]['error'] = $resp['error'];
                    $state[$key]['done'] = true;
                    continue;
                }
                $status = $resp['status'];
                $location = $resp['headers']['location'][0] ?? null;
                if ($status >= 300 && $status < 400 && $location !== null && $status !== 304) {
                    if (count($state[$key]['hops']) > $state[$key]['req']['maxHops']) {
                        $state[$key]['error'] = 'Too many redirects';
                        $state[$key]['done'] = true;
                        continue;
                    }
                    $next = self::resolveUrl($resp['url'], $location);
                    $scheme = strtolower((string) parse_url($next, PHP_URL_SCHEME));
                    if (!in_array($scheme, ['http', 'https'], true)) {
                        $state[$key]['error'] = 'Redirects to a non-web address (' . $scheme . ':)';
                        $state[$key]['done'] = true;
                        continue;
                    }
                    $state[$key]['next'] = $next;
                    continue;
                }
                $state[$key]['done'] = true;
            }
        }

        $out = [];
        foreach ($state as $key => $s) {
            if (!$s['done'] && $s['error'] === null) {
                $s['error'] = 'Too many redirects';
            }
            $last = $s['hops'] === [] ? null : $s['hops'][count($s['hops']) - 1];
            $final = ($last !== null && $last['error'] === null && $s['error'] === null) ? $last : null;
            $out[$key] = ['hops' => $s['hops'], 'final' => $final, 'error' => $s['error']];
        }
        return $out;
    }

    /** @return array{host:string}|string */
    private function checkUrl(string $url): array|string
    {
        $p = parse_url($url);
        if ($p === false || empty($p['host'])) {
            return 'Invalid URL';
        }
        $scheme = strtolower($p['scheme'] ?? '');
        if (!in_array($scheme, ['http', 'https'], true)) {
            return 'Only http/https is allowed';
        }
        $port = $p['port'] ?? ($scheme === 'https' ? 443 : 80);
        if (!in_array((int) $port, [80, 443], true)) {
            return 'Blocked: non-standard port ' . $port;
        }
        $host = strtolower(rtrim($p['host'], '.'));
        if (filter_var(trim($host, '[]'), FILTER_VALIDATE_IP)) {
            return IpPolicy::isPublic(trim($host, '[]')) ? 'Redirects to a raw IP address' : 'Blocked: private address';
        }
        try {
            Target::assertValidHostname($host);
        } catch (InvalidTarget $e) {
            return 'Blocked: ' . $e->getMessage();
        }
        return ['host' => $host];
    }

    /** @param list<string> $hosts */
    private function resolveHosts(array $hosts): void
    {
        if ($hosts === []) {
            return;
        }
        $queries = [];
        foreach ($hosts as $h) {
            $queries[$h . '|A'] = [$h, 'A'];
            $queries[$h . '|AAAA'] = [$h, 'AAAA'];
        }
        $res = $this->doh->resolveMany($queries);
        foreach ($hosts as $h) {
            $v4 = [];
            $v6 = [];
            foreach ($res[$h . '|A']['answers'] ?? [] as $a) {
                if ($a['type'] === 'A') {
                    $v4[] = $a['data'];
                }
            }
            foreach ($res[$h . '|AAAA']['answers'] ?? [] as $a) {
                if ($a['type'] === 'AAAA') {
                    $v6[] = $a['data'];
                }
            }
            $all = array_merge($v4, $v6);
            if ($all === []) {
                $nx = ($res[$h . '|A']['status'] ?? null) === 3;
                $this->dns[$h] = ['ips' => [], 'pin' => null, 'error' => $nx ? "{$h} does not exist (NXDOMAIN)" : "No IP address found for {$h}"];
                continue;
            }
            foreach ($all as $ip) {
                if (!IpPolicy::isPublic($ip)) {
                    $this->dns[$h] = ['ips' => $all, 'pin' => null, 'error' => "Blocked: {$h} resolves to a private or reserved address"];
                    continue 2;
                }
            }
            // Prefer IPv4: many shared hosts have no IPv6 egress.
            $this->dns[$h] = ['ips' => $all, 'pin' => $v4[0] ?? $v6[0], 'error' => null];
        }
    }

    /**
     * @param array<string,array{url:string,pin:?string,req:array<string,mixed>}> $batch
     * @return array<string,array<string,mixed>>
     */
    private function execute(array $batch): array
    {
        $mh = curl_multi_init();
        $handles = [];
        $buffers = [];
        foreach ($batch as $key => $item) {
            $url = $item['url'];
            $req = $item['req'];
            $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
            $host = strtolower((string) parse_url($url, PHP_URL_HOST));
            $port = (int) (parse_url($url, PHP_URL_PORT) ?: ($scheme === 'https' ? 443 : 80));
            $buffers[$key] = ['body' => '', 'headers' => [], 'truncated' => false, 'max' => (int) $req['maxBytes']];

            $ch = curl_init($url);
            // Request-specific headers replace defaults with the same name.
            $custom = array_map(static fn (string $hdr): string => strtolower(trim(explode(':', $hdr, 2)[0])), $req['headers']);
            $defaults = array_filter([
                'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language: en-KE,en;q=0.9',
            ], static fn (string $hdr): bool => !in_array(strtolower(explode(':', $hdr, 2)[0]), $custom, true));
            $headers = array_merge(array_values($defaults), $req['headers']);
            $opts = [
                CURLOPT_CUSTOMREQUEST => $req['method'] === 'HEAD' ? null : $req['method'],
                CURLOPT_NOBODY => $req['method'] === 'HEAD',
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
                CURLOPT_CONNECTTIMEOUT => $this->connectTimeout,
                CURLOPT_TIMEOUT => $this->timeout,
                CURLOPT_USERAGENT => $this->userAgent,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_ENCODING => '',
                CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_2TLS,
                // Certificate problems are reported by the TLS check; here we still want the page.
                CURLOPT_SSL_VERIFYPEER => false,
                CURLOPT_SSL_VERIFYHOST => 0,
                CURLOPT_COOKIESESSION => true,
                CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$buffers, $key): int {
                    $len = strlen($line);
                    $line = trim($line);
                    if ($line === '') {
                        return $len;
                    }
                    if (preg_match('#^HTTP/\S+\s+\d+#', $line)) {
                        $buffers[$key]['headers'] = [];
                        return $len;
                    }
                    $pos = strpos($line, ':');
                    if ($pos !== false && count($buffers[$key]['headers']) < 200) {
                        $name = strtolower(trim(substr($line, 0, $pos)));
                        $buffers[$key]['headers'][$name][] = substr(trim(substr($line, $pos + 1)), 0, 4096);
                    }
                    return $len;
                },
                CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$buffers, $key): int {
                    $room = $buffers[$key]['max'] - strlen($buffers[$key]['body']);
                    if ($room <= 0) {
                        $buffers[$key]['truncated'] = true;
                        return 0; // abort transfer
                    }
                    $buffers[$key]['body'] .= substr($chunk, 0, $room);
                    if (strlen($chunk) > $room) {
                        $buffers[$key]['truncated'] = true;
                        return 0;
                    }
                    return strlen($chunk);
                },
            ];
            if ($req['method'] === 'HEAD') {
                unset($opts[CURLOPT_CUSTOMREQUEST]);
            }
            if (!$this->allowEnvProxy) {
                $opts[CURLOPT_PROXY] = '';
                $opts[CURLOPT_NOPROXY] = '*';
                if ($item['pin'] !== null) {
                    $pin = str_contains($item['pin'], ':') ? '[' . $item['pin'] . ']' : $item['pin'];
                    $opts[CURLOPT_RESOLVE] = ["{$host}:{$port}:{$pin}"];
                    $opts[CURLOPT_IPRESOLVE] = str_contains($item['pin'], ':') ? CURL_IPRESOLVE_V6 : CURL_IPRESOLVE_V4;
                }
            }
            curl_setopt_array($ch, array_filter($opts, static fn ($v) => $v !== null));
            curl_multi_add_handle($mh, $ch);
            $handles[$key] = $ch;
        }

        do {
            $st = curl_multi_exec($mh, $running);
            if ($running) {
                curl_multi_select($mh, 0.5);
            }
        } while ($running && $st === CURLM_OK);

        $codes = [];
        while ($info = curl_multi_info_read($mh)) {
            foreach ($handles as $key => $ch) {
                if ($info['handle'] === $ch) {
                    $codes[$key] = $info['result'];
                }
            }
        }

        $out = [];
        foreach ($handles as $key => $ch) {
            $code = $codes[$key] ?? CURLE_OK;
            $truncated = $buffers[$key]['truncated'];
            $error = null;
            if ($code !== CURLE_OK && !($code === CURLE_WRITE_ERROR && $truncated)) {
                $error = self::friendlyError($code, curl_error($ch));
            }
            $ver = (int) curl_getinfo($ch, CURLINFO_HTTP_VERSION);
            $t = static fn (int $opt): int => (int) round(((int) curl_getinfo($ch, $opt)) / 1000);
            $out[$key] = [
                'url' => $batch[$key]['url'],
                'status' => (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE),
                'headers' => $buffers[$key]['headers'],
                'body' => $buffers[$key]['body'],
                'bytes' => strlen($buffers[$key]['body']),
                'truncated' => $truncated,
                'http_version' => match ($ver) {
                    CURL_HTTP_VERSION_1_0 => '1.0',
                    CURL_HTTP_VERSION_1_1 => '1.1',
                    CURL_HTTP_VERSION_2_0 => '2',
                    defined('CURL_HTTP_VERSION_3') ? CURL_HTTP_VERSION_3 : 30 => '3',
                    default => '?',
                },
                'ip' => (string) curl_getinfo($ch, CURLINFO_PRIMARY_IP),
                'time' => [
                    'connect' => $t(CURLINFO_CONNECT_TIME_T),
                    'tls' => $t(CURLINFO_APPCONNECT_TIME_T),
                    'ttfb' => $t(CURLINFO_STARTTRANSFER_TIME_T),
                    'total' => $t(CURLINFO_TOTAL_TIME_T),
                ],
                'error' => $error,
            ];
            curl_multi_remove_handle($mh, $ch);
            curl_close($ch);
        }
        curl_multi_close($mh);
        return $out;
    }

    private static function friendlyError(int $code, string $raw): string
    {
        return match ($code) {
            CURLE_OPERATION_TIMEDOUT => 'Timed out waiting for the server',
            CURLE_COULDNT_CONNECT => 'Connection refused or unreachable',
            CURLE_COULDNT_RESOLVE_HOST => 'Could not resolve host',
            CURLE_SSL_CONNECT_ERROR => 'TLS handshake failed',
            CURLE_GOT_NOTHING => 'Server closed the connection without a response',
            CURLE_RECV_ERROR, CURLE_SEND_ERROR => 'Network error while talking to the server',
            CURLE_TOO_MANY_REDIRECTS => 'Too many redirects',
            default => $raw !== '' ? $raw : 'Request failed (cURL ' . $code . ')',
        };
    }

    public static function resolveUrl(string $base, string $rel): string
    {
        $rel = trim($rel);
        if (preg_match('#^[a-z][a-z0-9+.-]*:#i', $rel)) {
            return $rel;
        }
        $b = parse_url($base);
        $scheme = $b['scheme'] ?? 'https';
        if (str_starts_with($rel, '//')) {
            return $scheme . ':' . $rel;
        }
        $authority = $scheme . '://' . ($b['host'] ?? '') . (isset($b['port']) ? ':' . $b['port'] : '');
        if (str_starts_with($rel, '/')) {
            return $authority . self::normalizePath($rel);
        }
        $dir = preg_replace('#/[^/]*$#', '/', $b['path'] ?? '/');
        if (str_starts_with($rel, '?')) {
            return $authority . ($b['path'] ?? '/') . $rel;
        }
        return $authority . self::normalizePath($dir . $rel);
    }

    private static function normalizePath(string $path): string
    {
        $query = '';
        if (($q = strpos($path, '?')) !== false) {
            $query = substr($path, $q);
            $path = substr($path, 0, $q);
        }
        $out = [];
        foreach (explode('/', $path) as $seg) {
            if ($seg === '..') {
                array_pop($out);
            } elseif ($seg !== '.') {
                $out[] = $seg;
            }
        }
        $p = implode('/', $out);
        return ($p === '' || $p[0] !== '/' ? '/' . ltrim($p, '/') : $p) . $query;
    }
}

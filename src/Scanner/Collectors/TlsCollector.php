<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Collectors;

use SiteScanner\Scanner\Net\Doh;
use SiteScanner\Scanner\Net\IpPolicy;
use SiteScanner\Scanner\Target;
use SiteScanner\Support\Config;

/**
 * Certificate and protocol inspection over a socket pinned to a vetted public IP.
 */
final class TlsCollector implements Collector
{
    private int $timeout;

    public function __construct(private readonly Doh $doh)
    {
        $this->timeout = Config::int('SCANNER_TLS_TIMEOUT', 5);
    }

    public function name(): string
    {
        return 'tls';
    }

    public function collect(Target $target): array
    {
        $host = $target->host;
        $addr = $this->doh->addresses($host);
        if ($addr['error'] !== null) {
            return ['reachable' => false, 'error' => $addr['error']];
        }
        foreach ($addr['ips'] as $ip) {
            if (!IpPolicy::isPublic($ip)) {
                return ['reachable' => false, 'error' => 'Blocked: resolves to a private or reserved address'];
            }
        }
        $v4 = array_values(array_filter($addr['ips'], static fn ($i) => !str_contains($i, ':')));
        $ip = $v4[0] ?? $addr['ips'][0];

        // 1) Inspect whatever certificate is served (no verification yet).
        $first = $this->handshake($ip, $host, false);
        if ($first['ok'] === false) {
            return ['reachable' => false, 'ip' => $ip, 'error' => $first['error']];
        }

        // 2) Is it trusted by a normal client?
        $verify = $this->handshake($ip, $host, true);

        // 3) Which protocol versions are accepted?
        $protocols = [];
        foreach (self::protocolMethods() as $label => $method) {
            $p = $this->handshake($ip, $host, false, $method);
            $protocols[$label] = $p['ok'] ? true : ($p['refused'] ? false : null);
        }

        $leaf = $first['cert'];
        $chain = $first['chain'];
        $leafInfo = self::certInfo($leaf);
        $chainInfo = array_map([self::class, 'certInfo'], $chain);

        $sans = $leafInfo['sans'];
        $hostnameMatch = self::matchesHost($host, $sans, $leafInfo['cn']);
        $variant = $target->variant();
        $variantCovered = $variant !== null ? self::matchesHost($variant, $sans, $leafInfo['cn']) : null;

        $now = time();
        $daysLeft = $leafInfo['valid_to'] !== null ? (int) floor(($leafInfo['valid_to'] - $now) / 86400) : null;
        $selfSigned = $leafInfo['subject'] === $leafInfo['issuer'] && count($chain) <= 1;

        // Intermediates signed with SHA-1 (ignore the leaf's own root, which may legitimately be SHA-1).
        $sha1 = [];
        foreach ($chainInfo as $i => $c) {
            $isRoot = $c['subject'] === $c['issuer'];
            if (!$isRoot && stripos((string) $c['sig_alg'], 'sha1') !== false) {
                $sha1[] = $c['cn'] ?? ('#' . $i);
            }
        }

        $verifyReason = null;
        if (!$verify['ok']) {
            $verifyReason = match (true) {
                $daysLeft !== null && $daysLeft < 0 => 'expired',
                $leafInfo['valid_from'] !== null && $leafInfo['valid_from'] > $now => 'not_yet_valid',
                !$hostnameMatch => 'hostname_mismatch',
                $selfSigned => 'self_signed',
                count($chain) <= 1 && $leafInfo['subject'] !== $leafInfo['issuer'] => 'incomplete_chain',
                default => 'untrusted',
            };
        }

        return [
            'reachable' => true,
            'ip' => $ip,
            'protocol' => $first['crypto']['protocol'] ?? null,
            'cipher' => $first['crypto']['cipher_name'] ?? null,
            'cipher_bits' => $first['crypto']['cipher_bits'] ?? null,
            'trusted' => $verify['ok'],
            'verify_error' => $verify['ok'] ? null : $verify['error'],
            'verify_reason' => $verifyReason,
            'hostname_match' => $hostnameMatch,
            'variant' => $variant,
            'variant_covered' => $variantCovered,
            'days_left' => $daysLeft,
            'self_signed' => $selfSigned,
            'chain_length' => count($chain),
            'sha1_in_chain' => $sha1,
            'protocols' => $protocols,
            'leaf' => $leafInfo,
            'chain' => array_map(static fn ($c) => [
                'cn' => $c['cn'], 'issuer_cn' => $c['issuer_cn'], 'sig_alg' => $c['sig_alg'], 'valid_to' => $c['valid_to'],
            ], $chainInfo),
        ];
    }

    /** @return array<string,int> */
    private static function protocolMethods(): array
    {
        $m = [
            'TLS 1.0' => STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT,
            'TLS 1.1' => STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT,
            'TLS 1.2' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT,
        ];
        if (defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
            $m['TLS 1.3'] = STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
        }
        return $m;
    }

    /**
     * @return array{ok:bool,refused:bool,error:?string,cert:mixed,chain:array<int,mixed>,crypto:array<string,mixed>}
     */
    private function handshake(string $ip, string $host, bool $verify, ?int $method = null): array
    {
        $ssl = [
            'peer_name' => $host,
            'SNI_enabled' => true,
            'verify_peer' => $verify,
            'verify_peer_name' => $verify,
            'allow_self_signed' => !$verify,
            'capture_peer_cert' => true,
            'capture_peer_cert_chain' => true,
            'disable_compression' => true,
        ];
        $ca = Config::str('CA_BUNDLE');
        if ($verify && $ca !== '' && is_file($ca)) {
            $ssl['cafile'] = $ca;
        }
        if ($method !== null) {
            $ssl['crypto_method'] = $method;
            // Let a modern OpenSSL still *try* legacy protocols so we can report them.
            $ssl['ciphers'] = 'DEFAULT:@SECLEVEL=0';
        }
        $ctx = stream_context_create(['ssl' => $ssl]);
        $addr = str_contains($ip, ':') ? "ssl://[{$ip}]:443" : "ssl://{$ip}:443";

        $warnings = [];
        set_error_handler(static function (int $no, string $msg) use (&$warnings): bool {
            $warnings[] = $msg;
            return true;
        });
        try {
            $fp = stream_socket_client($addr, $errno, $errstr, $this->timeout, STREAM_CLIENT_CONNECT, $ctx);
        } finally {
            restore_error_handler();
        }
        while (($e = openssl_error_string()) !== false) {
            $warnings[] = $e;
        }
        if ($fp === false) {
            $all = strtolower(implode(' ', $warnings) . ' ' . (string) $errstr);
            $tcpFailed = str_contains($all, 'connection refused') || str_contains($all, 'timed out') || str_contains($all, 'unreachable');
            $msg = match (true) {
                str_contains($all, 'timed out') => 'Port 443 timed out',
                str_contains($all, 'connection refused') => 'Port 443 refused the connection',
                str_contains($all, 'certificate verify failed') => 'Certificate verification failed',
                default => 'TLS handshake failed',
            };
            return ['ok' => false, 'refused' => !$tcpFailed, 'error' => $msg, 'cert' => null, 'chain' => [], 'crypto' => []];
        }
        $params = stream_context_get_params($fp);
        $meta = stream_get_meta_data($fp);
        fclose($fp);
        return [
            'ok' => true,
            'refused' => false,
            'error' => null,
            'cert' => $params['options']['ssl']['peer_certificate'] ?? null,
            'chain' => $params['options']['ssl']['peer_certificate_chain'] ?? [],
            'crypto' => $meta['crypto'] ?? [],
        ];
    }

    /** @return array<string,mixed> */
    private static function certInfo(mixed $cert): array
    {
        $empty = ['cn' => null, 'sans' => [], 'issuer' => '', 'issuer_cn' => null, 'issuer_org' => null, 'subject' => '', 'valid_from' => null, 'valid_to' => null, 'sig_alg' => null, 'key_type' => null, 'key_bits' => null, 'serial' => null];
        if ($cert === null || $cert === false) {
            return $empty;
        }
        $p = openssl_x509_parse($cert, false);
        if (!is_array($p)) {
            return $empty;
        }
        $sans = [];
        $ext = $p['extensions']['subjectAltName'] ?? '';
        foreach (explode(',', (string) $ext) as $part) {
            $part = trim($part);
            if (stripos($part, 'DNS:') === 0) {
                $sans[] = strtolower(substr($part, 4));
            }
        }
        $keyType = null;
        $keyBits = null;
        $pub = @openssl_pkey_get_public($cert);
        if ($pub !== false) {
            $d = openssl_pkey_get_details($pub);
            if (is_array($d)) {
                $keyBits = $d['bits'] ?? null;
                $keyType = match ($d['type'] ?? -1) {
                    OPENSSL_KEYTYPE_RSA => 'RSA',
                    OPENSSL_KEYTYPE_EC => 'EC',
                    OPENSSL_KEYTYPE_DSA => 'DSA',
                    default => 'Other',
                };
            }
        }
        $subject = $p['subject'] ?? [];
        $issuer = $p['issuer'] ?? [];
        $flat = static fn (array $a): string => implode(',', array_map(
            static fn ($k, $v) => $k . '=' . (is_array($v) ? implode('+', $v) : $v),
            array_keys($a),
            $a
        ));
        $first = static fn (mixed $v): ?string => $v === null ? null : (is_array($v) ? (string) reset($v) : (string) $v);
        return [
            'cn' => $first($subject['commonName'] ?? null),
            'sans' => array_slice($sans, 0, 100),
            'subject' => $flat($subject),
            'issuer' => $flat($issuer),
            'issuer_cn' => $first($issuer['commonName'] ?? null),
            'issuer_org' => $first($issuer['organizationName'] ?? null),
            'valid_from' => isset($p['validFrom_time_t']) ? (int) $p['validFrom_time_t'] : null,
            'valid_to' => isset($p['validTo_time_t']) ? (int) $p['validTo_time_t'] : null,
            'sig_alg' => $p['signatureTypeLN'] ?? ($p['signatureTypeSN'] ?? null),
            'key_type' => $keyType,
            'key_bits' => $keyBits,
            'serial' => $p['serialNumberHex'] ?? null,
        ];
    }

    /** @param list<string> $sans */
    public static function matchesHost(string $host, array $sans, ?string $cn): bool
    {
        $names = $sans !== [] ? $sans : ($cn !== null ? [strtolower($cn)] : []);
        foreach ($names as $name) {
            if ($name === $host) {
                return true;
            }
            if (str_starts_with($name, '*.')) {
                $suffix = substr($name, 1); // ".example.com"
                if (str_ends_with($host, $suffix) && substr_count(substr($host, 0, -strlen($suffix)), '.') === 0 && strlen($host) > strlen($suffix)) {
                    return true;
                }
            }
        }
        return false;
    }
}

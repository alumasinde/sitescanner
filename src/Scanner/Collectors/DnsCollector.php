<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Collectors;

use SiteScanner\Scanner\Net\Doh;
use SiteScanner\Scanner\Target;

final class DnsCollector implements Collector
{
    public const DKIM_SELECTORS = ['google', 'selector1', 'selector2', 'default', 'k1', 's1', 's2', 'mail', 'dkim', 'mandrill', 'smtp', 'zoho', 'mxvault'];

    public function __construct(private readonly Doh $doh)
    {
    }

    public function name(): string
    {
        return 'dns';
    }

    public function collect(Target $target): array
    {
        $h = $target->host;
        $apex = $target->apex;
        $q = [
            'a' => [$h, 'A'],
            'aaaa' => [$h, 'AAAA'],
            'cname' => [$h, 'CNAME'],
            'ns' => [$apex, 'NS'],
            'soa' => [$apex, 'SOA'],
            'mx' => [$apex, 'MX'],
            'txt' => [$apex, 'TXT'],
            'dmarc' => ['_dmarc.' . $apex, 'TXT'],
            'caa_host' => [$h, 'CAA'],
            'caa_apex' => [$apex, 'CAA'],
            'ds' => [$apex, 'DS'],
            'dnskey' => [$apex, 'DNSKEY'],
            'mta_sts' => ['_mta-sts.' . $apex, 'TXT'],
            'tls_rpt' => ['_smtp._tls.' . $apex, 'TXT'],
            'bimi' => ['default._bimi.' . $apex, 'TXT'],
        ];
        foreach (self::DKIM_SELECTORS as $sel) {
            $q['dkim_' . $sel] = [$sel . '._domainkey.' . $apex, 'TXT'];
        }
        $r = $this->doh->resolveMany($q);

        $pick = static function (array $res, string $type): array {
            $out = [];
            foreach ($res['answers'] as $a) {
                if ($a['type'] === $type) {
                    $out[] = $a['data'];
                }
            }
            return array_values(array_unique($out));
        };

        $ns = $pick($r['ns'], 'NS');
        // Resolve name servers to check network diversity.
        $nsIps = [];
        if ($ns !== []) {
            $nq = [];
            foreach (array_slice($ns, 0, 8) as $i => $n) {
                $nq['ns' . $i] = [$n, 'A'];
            }
            foreach ($this->doh->resolveMany($nq) as $k => $res) {
                $nsIps[$ns[(int) substr($k, 2)]] = $pick($res, 'A');
            }
        }

        $txt = $pick($r['txt'], 'TXT');
        $spf = array_values(array_filter($txt, static fn ($t) => stripos(trim($t), 'v=spf1') === 0));
        $dmarc = array_values(array_filter($pick($r['dmarc'], 'TXT'), static fn ($t) => stripos(trim($t), 'v=DMARC1') === 0));

        $dkimFound = [];
        foreach (self::DKIM_SELECTORS as $sel) {
            foreach ($pick($r['dkim_' . $sel], 'TXT') as $t) {
                if (stripos($t, 'p=') !== false || stripos($t, 'v=DKIM1') !== false) {
                    $dkimFound[] = $sel;
                    break;
                }
            }
            // CNAME-delegated DKIM (e.g. Microsoft 365) counts as present.
            foreach ($r['dkim_' . $sel]['answers'] as $a) {
                if ($a['type'] === 'CNAME') {
                    $dkimFound[] = $sel;
                    break;
                }
            }
        }

        $cnames = [];
        foreach ([$r['a'], $r['cname']] as $res) {
            foreach ($res['answers'] as $a) {
                if ($a['type'] === 'CNAME') {
                    $cnames[] = $a['data'];
                }
            }
        }

        $caa = $pick($r['caa_host'], 'CAA');
        $caaAt = $caa !== [] ? $target->host : null;
        if ($caa === []) {
            $caa = $pick($r['caa_apex'], 'CAA');
            $caaAt = $caa !== [] ? $apex : null;
        }

        $errors = [];
        foreach (['a', 'ns', 'mx', 'txt'] as $k) {
            if ($r[$k]['error'] !== null && $r[$k]['status'] === null) {
                $errors[] = strtoupper($k) . ': ' . $r[$k]['error'];
            }
        }

        return [
            'host' => $h,
            'apex' => $apex,
            'status' => $r['a']['status'],
            'a' => $pick($r['a'], 'A'),
            'aaaa' => $pick($r['aaaa'], 'AAAA'),
            'cname_chain' => array_values(array_unique($cnames)),
            'ns' => $ns,
            'ns_ips' => $nsIps,
            'soa' => $pick($r['soa'], 'SOA')[0] ?? null,
            'mx' => $pick($r['mx'], 'MX'),
            'txt' => array_map(static fn ($t) => mb_substr($t, 0, 500), $txt),
            'spf' => $spf,
            'dmarc' => $dmarc,
            'dkim_selectors_found' => array_values(array_unique($dkimFound)),
            'dkim_selectors_checked' => self::DKIM_SELECTORS,
            'caa' => $caa,
            'caa_at' => $caaAt,
            'dnssec' => [
                'ds' => $pick($r['ds'], 'DS') !== [],
                'dnskey' => $pick($r['dnskey'], 'DNSKEY') !== [],
                'ad' => (bool) $r['a']['ad'] || (bool) $r['soa']['ad'],
                'servfail' => $r['a']['status'] === 2 || $r['soa']['status'] === 2,
                'resolver_supports' => $r['a']['error'] === null && $r['a']['status'] !== null,
            ],
            'mta_sts' => array_values(array_filter($pick($r['mta_sts'], 'TXT'), static fn ($t) => stripos($t, 'v=STSv1') === 0)),
            'tls_rpt' => array_values(array_filter($pick($r['tls_rpt'], 'TXT'), static fn ($t) => stripos($t, 'v=TLSRPTv1') === 0)),
            'bimi' => $pick($r['bimi'], 'TXT') !== [],
            'errors' => $errors,
        ];
    }
}

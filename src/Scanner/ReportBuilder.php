<?php

declare(strict_types=1);

namespace SiteScanner\Scanner;

use SiteScanner\Scanner\Rules\Catalog;
use SiteScanner\Scanner\Rules\RuleEngine;

/**
 * Observations → findings → score → the report JSON the UI renders.
 */
final class ReportBuilder
{
    /**
     * @param array<string,array<string,mixed>|null> $obs
     * @param array<string,string> $errors collector => message
     * @return array<string,mixed>
     */
    public static function build(string $host, array $obs, array $errors): array
    {
        $raw = (new RuleEngine())->evaluate($obs);
        $findings = [];
        $seen = [];
        foreach ($raw as $r) {
            $meta = Catalog::get($r['id']);
            if ($meta === null || isset($seen[$r['id']])) {
                continue;
            }
            $seen[$r['id']] = true;
            $fail = $r['status'] === 'fail';
            $evidence = $r['evidence'];
            if (is_string($evidence)) {
                $evidence = $evidence === '' ? [] : [$evidence];
            }
            $findings[] = [
                'id' => $r['id'],
                'category' => $meta['category'],
                'status' => $r['status'],
                'severity' => $fail ? ($r['severity'] ?? $meta['severity']) : 'pass',
                'confidence' => $r['confidence'],
                'title' => $fail ? $meta['title'] : $meta['pass'],
                'why' => $fail ? $meta['why'] : null,
                'fix' => $fail ? $meta['fix'] : null,
                'evidence' => array_map(static fn ($e) => mb_substr((string) $e, 0, 600), array_slice((array) $evidence, 0, 12)),
                'detail' => $r['detail'],
            ];
        }

        usort($findings, static function (array $a, array $b): int {
            $sa = $a['status'] === 'pass' ? 9 : Scorer::SEVERITY_ORDER[$a['severity']];
            $sb = $b['status'] === 'pass' ? 9 : Scorer::SEVERITY_ORDER[$b['severity']];
            return [$sa, $a['category'], $a['id']] <=> [$sb, $b['category'], $b['id']];
        });

        $score = Scorer::score($findings);

        return [
            'host' => $host,
            'score' => $score['score'],
            'grade' => $score['grade'],
            'cap' => $score['cap'],
            'counts' => $score['counts'],
            'categories' => $score['categories'],
            'scoring_version' => Scorer::VERSION,
            'findings' => $findings,
            'facts' => self::facts($obs),
            'errors' => $errors,
            'partial' => $errors !== [],
            'summary' => self::summary($score),
        ];
    }

    /** @param array{score:int,grade:string,counts:array<string,int>} $score */
    private static function summary(array $score): string
    {
        $c = $score['counts'];
        $serious = $c['critical'] + $c['high'];
        if ($c['critical'] > 0) {
            return "Urgent: {$c['critical']} critical issue" . ($c['critical'] > 1 ? 's' : '') . ' need fixing now. Visitors may already be seeing security warnings.';
        }
        if ($serious > 0) {
            return "{$serious} high-priority issue" . ($serious > 1 ? 's' : '') . ' to fix. These put visitors or your search ranking at real risk.';
        }
        if ($c['medium'] > 0) {
            return 'A solid base with ' . $c['medium'] . ' improvement' . ($c['medium'] > 1 ? 's' : '') . ' worth making for better security and visibility.';
        }
        return 'Excellent. No significant problems found. Keep certificates renewing and software updated.';
    }

    /**
     * Compact, display-ready facts for the "Details" tabs.
     * @param array<string,array<string,mixed>|null> $obs
     * @return array<string,mixed>
     */
    private static function facts(array $obs): array
    {
        $tls = $obs['tls'] ?? null;
        $http = $obs['http'] ?? null;
        $dns = $obs['dns'] ?? null;
        $extras = $obs['extras'] ?? null;
        $page = $http['page'] ?? null;

        return [
            'tls' => $tls === null ? null : [
                'reachable' => $tls['reachable'],
                'error' => $tls['error'] ?? null,
                'ip' => $tls['ip'] ?? null,
                'protocol' => $tls['protocol'] ?? null,
                'cipher' => $tls['cipher'] ?? null,
                'trusted' => $tls['trusted'] ?? null,
                'days_left' => $tls['days_left'] ?? null,
                'protocols' => $tls['protocols'] ?? [],
                'subject' => $tls['leaf']['cn'] ?? null,
                'sans' => $tls['leaf']['sans'] ?? [],
                'issuer' => $tls['leaf']['issuer_org'] ?? ($tls['leaf']['issuer_cn'] ?? null),
                'valid_from' => $tls['leaf']['valid_from'] ?? null,
                'valid_to' => $tls['leaf']['valid_to'] ?? null,
                'key' => isset($tls['leaf']['key_type']) ? $tls['leaf']['key_type'] . ' ' . $tls['leaf']['key_bits'] : null,
                'sig_alg' => $tls['leaf']['sig_alg'] ?? null,
                'chain' => $tls['chain'] ?? [],
            ],
            'redirects' => $http === null ? null : [
                'http' => array_map([self::class, 'hop'], $http['http']['hops']),
                'http_error' => $http['http']['error'],
                'https' => array_map([self::class, 'hop'], $http['https']['hops']),
                'https_error' => $http['https']['error'],
                'variant' => $http['variant'] === null ? null : [
                    'host' => $http['variant']['host'],
                    'hops' => array_map([self::class, 'hop'], $http['variant']['hops']),
                    'error' => $http['variant']['error'],
                ],
            ],
            'response' => ($http['final'] ?? null) === null ? null : [
                'url' => $http['final']['url'],
                'status' => $http['final']['status'],
                'http_version' => $http['final']['http_version'],
                'ip' => $http['final']['ip'],
                'bytes' => $http['final']['bytes'],
                'time' => $http['final']['time'],
                'headers' => $http['final']['headers'],
            ],
            'cookies' => $http['cookies'] ?? [],
            'tech' => $http['tech'] ?? [],
            'page' => $page === null ? null : [
                'title' => $page['title'], 'meta_description' => $page['meta_description'], 'h1' => $page['h1'],
                'lang' => $page['lang'], 'canonical' => $page['canonical'], 'viewport' => $page['viewport'],
                'robots_meta' => $page['robots_meta'], 'charset' => $page['charset'], 'generator' => $page['generator'],
                'twitter_card' => $page['twitter_card'],
                'og' => $page['og'], 'images' => $page['images'], 'images_missing_alt' => $page['images_missing_alt'],
                'scripts' => $page['scripts_external'], 'inline_scripts' => $page['scripts_inline'], 'stylesheets' => $page['stylesheets'],
                'third_party_hosts' => $page['script_origins'], 'word_count' => $page['word_count'], 'links' => $page['links'],
                'forms' => $page['forms'], 'json_ld' => $page['json_ld'],
            ],
            'dns' => $dns === null ? null : [
                'a' => $dns['a'], 'aaaa' => $dns['aaaa'], 'cname' => $dns['cname_chain'], 'ns' => $dns['ns'], 'ns_ips' => $dns['ns_ips'],
                'soa' => $dns['soa'], 'mx' => $dns['mx'],
                'spf' => $dns['spf'], 'dmarc' => $dns['dmarc'], 'dkim' => $dns['dkim_selectors_found'], 'caa' => $dns['caa'],
                'dnssec' => $dns['dnssec'], 'mta_sts' => $dns['mta_sts'] !== [], 'tls_rpt' => $dns['tls_rpt'] !== [], 'bimi' => $dns['bimi'],
                'txt' => $dns['txt'],
            ],
            'dns' => $dns === null ? null : [
                'a' => $dns['a'], 'aaaa' => $dns['aaaa'], 'cname' => $dns['cname_chain'], 'ns' => $dns['ns'], 'mx' => $dns['mx'],
                'spf' => $dns['spf'], 'dmarc' => $dns['dmarc'], 'dkim' => $dns['dkim_selectors_found'], 'caa' => $dns['caa'],
                'dnssec' => $dns['dnssec'], 'mta_sts' => $dns['mta_sts'] !== [], 'tls_rpt' => $dns['tls_rpt'] !== [], 'bimi' => $dns['bimi'],
                'txt' => $dns['txt'],
            ],
            'extras' => $extras === null ? null : [
                'robots' => $extras['robots'], 'sitemap' => $extras['sitemap'], 'security_txt' => $extras['security_txt'],
                'status_404' => $extras['status_404'], 'cors' => $extras['cors'],
            ],
        ];
    }

    /** @param array<string,mixed> $h @return array<string,mixed> */
    private static function hop(array $h): array
    {
        return ['url' => $h['url'], 'status' => $h['status'], 'location' => $h['headers']['location'][0] ?? null, 'error' => $h['error'], 'ms' => $h['time']['total'] ?? null];
    }
}

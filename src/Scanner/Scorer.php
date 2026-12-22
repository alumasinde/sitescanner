<?php

declare(strict_types=1);

namespace SiteScanner\Scanner;

use SiteScanner\Scanner\Rules\Catalog;

/**
 * Transparent, deterministic, versioned scoring.
 *
 * Each category starts at 100 and loses penalty × confidence per failed check.
 * Overall = weighted average of the categories that were actually evaluated.
 * Caps stop one serious security problem from being averaged away.
 */
final class Scorer
{
    public const VERSION = '2026.3';

    public const PENALTY = ['critical' => 60, 'high' => 30, 'medium' => 15, 'low' => 5, 'info' => 0];
    public const CONFIDENCE = ['confirmed' => 1.0, 'likely' => 0.7, 'possible' => 0.3];
    public const SEVERITY_ORDER = ['critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3, 'info' => 4];

    /**
     * @param list<array<string,mixed>> $findings fully enriched findings
     * @return array{score:int,grade:string,categories:list<array<string,mixed>>,cap:?string,counts:array<string,int>}
     */
    public static function score(array $findings): array
    {
        $cats = [];
        foreach (Catalog::CATEGORIES as $key => $meta) {
            $cats[$key] = ['key' => $key, 'label' => $meta['label'], 'group' => $meta['group'], 'weight' => $meta['weight'],
                'score' => 100.0, 'evaluated' => false, 'failed' => 0, 'passed' => 0];
        }
        $counts = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0, 'pass' => 0];
        $cap = null;
        $capValue = 100;
        $mediumPlus = false;

        foreach ($findings as $f) {
            $c = $f['category'];
            if (!isset($cats[$c])) {
                continue;
            }
            $cats[$c]['evaluated'] = true;
            if ($f['status'] === 'pass') {
                $cats[$c]['passed']++;
                $counts['pass']++;
                continue;
            }
            $sev = $f['severity'];
            $counts[$sev]++;
            if ($sev !== 'info') {
                $cats[$c]['failed']++;
            }
            $cats[$c]['score'] -= self::PENALTY[$sev] * (self::CONFIDENCE[$f['confidence']] ?? 1.0);
            if (in_array($sev, ['critical', 'high', 'medium'], true)) {
                $mediumPlus = true;
            }
            if (Catalog::CATEGORIES[$c]['group'] !== 'security') {
                continue;
            }
            if (in_array($f['id'], ['TLS-002', 'TLS-003', 'TLS-005'], true) && $capValue > 20) {
                $capValue = 20;
                $cap = 'The certificate is expired, untrusted or for the wrong name, so browsers block the site. Score capped at 20.';
            } elseif ($sev === 'critical' && $f['confidence'] === 'confirmed' && $capValue > 40) {
                $capValue = 40;
                $cap = 'A critical security issue caps the score at 40 until it is fixed.';
            } elseif ($sev === 'high' && $f['confidence'] !== 'possible' && $capValue > 69) {
                $capValue = 69;
                $cap = 'High-severity security issues cap the score at 69 until they are fixed.';
            }
        }

        $weighted = 0.0;
        $weights = 0;
        foreach ($cats as &$cat) {
            $cat['score'] = (int) round(max(0.0, $cat['score']));
            if ($cat['evaluated']) {
                $weighted += $cat['score'] * $cat['weight'];
                $weights += $cat['weight'];
            }
        }
        unset($cat);

        $score = $weights > 0 ? (int) round($weighted / $weights) : 0;
        if ($score > $capValue) {
            $score = $capValue;
        } else {
            $cap = $score < $capValue ? null : $cap;
        }

        return [
            'score' => $score,
            'grade' => self::grade($score, $mediumPlus),
            'categories' => array_values(array_map(static function (array $c): array {
                $c['score'] = $c['evaluated'] ? $c['score'] : null;
                return $c;
            }, $cats)),
            'cap' => $cap,
            'counts' => $counts,
        ];
    }

    public static function grade(int $score, bool $hasMediumOrWorse): string
    {
        return match (true) {
            $score >= 95 && !$hasMediumOrWorse => 'A+',
            $score >= 90 => 'A',
            $score >= 80 => 'B',
            $score >= 70 => 'C',
            $score >= 50 => 'D',
            default => 'F',
        };
    }
}

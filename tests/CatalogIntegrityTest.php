<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Rules\Catalog;
use SiteScanner\Scanner\Scorer;

/**
 * Guards the contract between rule IDs in code and their catalog entries:
 * every check the engine can emit must have display text, a valid category
 * and a known severity.
 */
final class CatalogIntegrityTest extends TestCase
{
    public function testEveryRuleIsWellFormed(): void
    {
        $validSeverities = array_keys(Scorer::PENALTY);
        foreach (Catalog::RULES as $id => $rule) {
            self::assertMatchesRegularExpression('/^[A-Z]{2,5}(?:-[A-Z]+)*-\d{3}$/', $id, "$id has an unexpected format");
            self::assertArrayHasKey($rule['category'] ?? '', Catalog::CATEGORIES, "$id category is unknown");
            self::assertContains($rule['severity'] ?? null, $validSeverities, "$id severity is unknown");
            foreach (['title', 'pass', 'why', 'fix'] as $key) {
                self::assertNotEmpty($rule[$key] ?? null, "$id is missing '$key'");
            }
        }
        self::assertGreaterThan(60, count(Catalog::RULES));
    }

    public function testEveryEmittedRuleIdExistsInCatalog(): void
    {
        $ids = [];
        foreach (['RuleEngine.php', 'Scorer.php'] as $file) {
            foreach ([dirname(__DIR__) . '/src/Scanner/Rules/' . $file, dirname(__DIR__) . '/src/Scanner/' . $file] as $path) {
                if (!is_file($path)) {
                    continue;
                }
                preg_match_all('/\'([A-Z]{2,5}(?:-[A-Z]+)*-\d{3})\'/', (string) file_get_contents($path), $m);
                $ids = array_merge($ids, $m[1]);
            }
        }
        $ids = array_unique($ids);
        self::assertGreaterThan(60, count($ids), 'Expected to find rule IDs in source');
        foreach ($ids as $id) {
            self::assertArrayHasKey($id, Catalog::RULES, "Rule $id is emitted by code but has no catalog entry");
        }
    }

    public function testCategoryWeightsSumTo100(): void
    {
        $sum = 0;
        foreach (Catalog::CATEGORIES as $key => $meta) {
            self::assertNotEmpty($meta['label'], "$key needs a label");
            self::assertContains($meta['group'], ['security', 'health'], "$key has an unknown group");
            $sum += $meta['weight'];
        }
        self::assertSame(100, $sum);
    }
}

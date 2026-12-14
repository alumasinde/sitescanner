<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Scorer;

final class ScorerTest extends TestCase
{
    /** @return array{status:string,severity:?string,confidence:string,id:string,category:string} */
    private static function finding(string $id, string $category, string $status = 'fail', ?string $severity = 'medium', string $confidence = 'confirmed'): array
    {
        return ['id' => $id, 'category' => $category, 'status' => $status, 'severity' => $severity, 'confidence' => $confidence];
    }

    #[DataProvider('gradeCases')]
    public function testGrade(int $score, bool $mediumPlus, string $expected): void
    {
        self::assertSame($expected, Scorer::grade($score, $mediumPlus));
    }

    /** @return iterable<string,array{int,bool,string}> */
    public static function gradeCases(): iterable
    {
        yield 'perfect' => [100, false, 'A+'];
        yield 'a+ boundary' => [95, false, 'A+'];
        yield 'a+ blocked by medium issue' => [97, true, 'A'];
        yield 'a boundary' => [90, false, 'A'];
        yield 'b' => [80, false, 'B'];
        yield 'c' => [70, false, 'C'];
        yield 'd' => [50, false, 'D'];
        yield 'f below 50' => [49, false, 'F'];
        yield 'f zero' => [0, false, 'F'];
    }

    public function testEmptyFindings(): void
    {
        $r = Scorer::score([]);
        self::assertSame(0, $r['score']);
        self::assertSame('F', $r['grade']);
        self::assertNull($r['cap']);
    }

    public function testAllPassIsAplus(): void
    {
        $r = Scorer::score([
            self::finding('TLS-001', 'tls', 'pass', null),
            self::finding('HDR-CSP-001', 'headers', 'pass', null),
            self::finding('SEO-001', 'seo', 'pass', null),
        ]);
        self::assertSame(100, $r['score']);
        self::assertSame('A+', $r['grade']);
    }

    public function testWeightedAverageAndCounts(): void
    {
        // tls (weight 20) loses 15 for a medium, seo (weight 10) loses 5 for a low.
        $r = Scorer::score([
            self::finding('TLS-004', 'tls', 'fail', 'medium'),
            self::finding('SEO-018', 'seo', 'fail', 'low'),
        ]);
        $expected = (int) round((85 * 20 + 95 * 10) / 30);
        self::assertSame($expected, $r['score']);
        self::assertSame(1, $r['counts']['medium']);
        self::assertSame(1, $r['counts']['low']);
    }

    public function testInfoSeverityNoPenalty(): void
    {
        $r = Scorer::score([self::finding('SEO-020', 'seo', 'fail', 'info')]);
        self::assertSame(100, $r['score']);
        self::assertSame('A+', $r['grade']);
        self::assertSame(1, $r['counts']['info']);
        self::assertSame(0, $r['counts']['pass']);
    }

    public function testCertificateCapAt20(): void
    {
        $r = Scorer::score([self::finding('TLS-003', 'tls', 'fail', 'critical')]);
        self::assertSame(20, $r['score']);
        self::assertStringContainsString('20', (string) $r['cap']);
    }

    public function testCriticalSecurityCapAt40(): void
    {
        $r = Scorer::score([self::finding('CORS-001', 'info', 'fail', 'critical')]);
        // critical in a security category caps at 40, though the category penalty alone (60) drops it lower
        self::assertLessThanOrEqual(40, $r['score']);
        self::assertNotNull($r['cap']);
    }

    public function testHighSecurityCapAt69(): void
    {
        $r = Scorer::score([
            self::finding('HDR-XFO-001', 'headers', 'fail', 'high'),
            self::finding('SEO-001', 'seo', 'pass', null),
        ]);
        // raw score would be (70*15 + 100*10)/25 = 82; capped to 69
        self::assertSame(69, $r['score']);
        self::assertStringContainsString('69', (string) $r['cap']);
    }

    public function testPossibleConfidenceDoesNotCap(): void
    {
        $r = Scorer::score([self::finding('MAIL-DKIM-001', 'dns', 'fail', 'high', 'possible')]);
        self::assertNull($r['cap']);
        // penalty: 30 * 0.3 = 9 -> dns score 91
        self::assertSame(91, $r['score']);
    }

    public function testNonSecurityCriticalDoesNotCap(): void
    {
        $r = Scorer::score([self::finding('SEO-999', 'seo', 'fail', 'critical')]);
        self::assertNull($r['cap']);
        self::assertSame(40, $r['score']);
    }
}

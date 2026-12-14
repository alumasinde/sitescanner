<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Keywords\KeywordExtractor;
use SiteScanner\Scanner\Keywords\KeywordService;

final class KeywordTargetsTest extends TestCase
{
    private const PAGE = <<<'HTML'
        <html><head><title>Web Design, Business Systems &amp; KRA Services Kenya | AlbaTech Solutions</title>
        <meta name="description" content="AlbaTech Solutions builds websites, business systems and handles KRA PIN registration and returns in Nairobi."></head>
        <body><h1>Web Design, Business Systems &amp; KRA Services</h1>
        <ul><li>Web Design</li><li>Hosting</li><li>KRA PIN Registration</li></ul>
        <h2>KRA Services</h2><p>We file KRA returns for businesses in Nairobi.</p>
        <h2>Business Systems</h2><p>Point of sale and payroll business systems.</p></body></html>
        HTML;

    public function testPhrasesDoNotCrossPunctuationOrBlocks(): void
    {
        $kw = array_column(KeywordExtractor::extract(self::PAGE, 80)['keywords'], 'keyword');
        self::assertContains('web design', $kw);
        self::assertContains('kra services', $kw);
        self::assertNotContains('design business', $kw);
        self::assertNotContains('systems kra', $kw);
        self::assertNotContains('design hosting', $kw);
    }

    public function testTargetsAreRealPhrasesWithoutBrandOrFragments(): void
    {
        $targets = array_column(KeywordService::pickTargets(KeywordExtractor::extract(self::PAGE, 80)['keywords'], 'albatechsolutions', 8), 'keyword');
        self::assertContains('web design', $targets);
        self::assertContains('business systems', $targets);
        foreach ($targets as $t) {
            self::assertStringNotContainsString('albatech', $t);
            self::assertStringContainsString(' ', $t, "single word '$t' picked although phrases exist");
        }
        // No phrase is a piece of another picked phrase.
        foreach ($targets as $a) {
            foreach ($targets as $b) {
                if ($a !== $b) {
                    self::assertStringNotContainsString(" $a ", " $b ");
                }
            }
        }
    }
}

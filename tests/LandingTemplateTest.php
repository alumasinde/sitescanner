<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\TestCase;
use SiteScanner\Controllers\PageController;
use SiteScanner\Support\View;

/**
 * The server-rendered landing page is what crawlers index, so it must show the
 * real feature/check/FAQ text (Twig cannot destructure lists in a for loop).
 */
final class LandingTemplateTest extends TestCase
{
    public function testLandingRendersRealContent(): void
    {
        $content = (new \ReflectionMethod(PageController::class, 'landingContent'))->invoke(null);
        $html = View::render('partials/landing.twig', ['page' => ['landing' => $content]]);

        self::assertStringNotContainsString('>Array<', $html);
        self::assertStringContainsString('<h3>SSL &amp; HTTPS</h3>', $html);
        self::assertStringContainsString('<a href="/check/dmarc">Email protection</a>', $html);
        self::assertStringContainsString('Is the website security check really free?', $html);
        // Every check links to a real /check/* page for internal link equity.
        foreach ($content['checks'] as [$title, $text, $link]) {
            self::assertMatchesRegularExpression('#^/check/[a-z0-9-]+$#', (string) $link, "$title has no check page");
        }
    }
}

<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\TestCase;
use SiteScanner\Support\CheckPages;

final class CheckPagesTest extends TestCase
{
    public function testEveryPageIsCompleteAndWellFormed(): void
    {
        $all = CheckPages::all();
        self::assertGreaterThanOrEqual(15, count($all), 'expected a solid set of check pages');
        foreach ($all as $slug => $page) {
            self::assertMatchesRegularExpression('/^[a-z0-9-]{2,40}$/', $slug, "$slug: bad slug");
            self::assertContains($page['tool'], ['scan', 'keywords'], "$slug: bad tool");
            self::assertNotSame('', trim($page['title']), "$slug: empty title");
            self::assertLessThanOrEqual(70, mb_strlen($page['title']), "$slug: title over 70 chars gets truncated");
            self::assertNotSame('', trim($page['h1']), "$slug: empty h1");
            self::assertGreaterThanOrEqual(80, mb_strlen($page['desc']), "$slug: meta description too thin");
            self::assertLessThanOrEqual(165, mb_strlen($page['desc']), "$slug: meta description over ~160 chars");
            self::assertGreaterThanOrEqual(200, mb_strlen($page['intro']), "$slug: intro too thin to rank");
            self::assertGreaterThanOrEqual(4, count($page['bullets']), "$slug: needs at least 4 bullets");
            self::assertGreaterThanOrEqual(3, count($page['related']), "$slug: needs internal links");
            foreach ($page['related'] as $rel) {
                self::assertArrayHasKey($rel, $all, "$slug: related page '$rel' does not exist");
                self::assertNotSame($slug, $rel, "$slug: cannot relate to itself");
            }
        }
    }

    public function testRelatedLinksAreReciprocalEnough(): void
    {
        // Not strict symmetry, but every page should be reachable: it must be
        // linked from at least one other page or it orphans in Google's eyes.
        $all = CheckPages::all();
        $linked = [];
        foreach ($all as $page) {
            foreach ($page['related'] as $rel) {
                $linked[$rel] = true;
            }
        }
        foreach (array_keys($all) as $slug) {
            self::assertArrayHasKey($slug, $linked, "$slug is orphaned: no other page links to it");
        }
    }

    public function testPaths(): void
    {
        $paths = CheckPages::paths();
        self::assertCount(count(CheckPages::all()), $paths);
        foreach ($paths as $p) {
            self::assertStringStartsWith('/check/', $p);
        }
    }
}

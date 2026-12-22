<?php

declare(strict_types=1);

namespace SiteScanner\Tests;

use PHPUnit\Framework\TestCase;
use SiteScanner\Scanner\Collectors\PageAnalyzer;

final class PageAnalyzerTest extends TestCase
{
    private const HTML = <<<'HTML'
        <!doctype html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <title>A Sensible Page Title</title>
        <meta name="description" content="Kenya's fastest widget shop. Free delivery in Nairobi, Mombasa and Kisumu. Order online today and pay with M-Pesa.">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="generator" content="WordPress 6.4.2">
        <meta property="og:title" content="Widget Shop">
        <meta property="og:image" content="https://example.co.ke/og.png">
        <meta name="twitter:card" content="summary_large_image">
        <link rel="canonical" href="https://example.co.ke/">
        <link rel="icon" href="/favicon.ico">
        <script type="application/ld+json">{"@context":"https://schema.org"}</script>
        <script src="https://cdn.example.com/lib.js"></script>
        <script src="http://insecure.example.com/bad.js"></script>
        </head>
        <body>
        <h1>Welcome</h1>
        <img src="http://insecure.example.com/logo.png">
        <img src="/ok.png" alt="logo">
        <form action="http://insecure.example.com/login"><input name="u"></form>
        <a href="tel:+254700000000">Call us</a>
        </body>
        </html>
        HTML;

    /** @return array<string,mixed> */
    private static function analyze(string $html = self::HTML, string $url = 'https://example.co.ke/'): array
    {
        return PageAnalyzer::analyze($html, $url);
    }

    public function testEmptyHtml(): void
    {
        $f = self::analyze('');
        self::assertFalse($f['parse_ok']);
        self::assertNull($f['title']);
    }

    public function testTitleAndMeta(): void
    {
        $f = self::analyze();
        self::assertTrue($f['parse_ok']);
        self::assertSame('A Sensible Page Title', $f['title']);
        self::assertSame(21, $f['title_length']);
        self::assertNotNull($f['meta_description']);
        self::assertSame(mb_strlen((string) $f['meta_description']), $f['meta_description_length']);
        self::assertSame('width=device-width, initial-scale=1', $f['viewport']);
        self::assertSame('en', $f['lang']);
        self::assertSame('utf-8', $f['charset']);
    }

    public function testSocialFacts(): void
    {
        $f = self::analyze();
        self::assertSame('Widget Shop', $f['og']['title']);
        self::assertSame('https://example.co.ke/og.png', $f['og']['image']);
        self::assertSame('summary_large_image', $f['twitter_card']);
        self::assertTrue($f['favicon']);
        self::assertSame(1, $f['json_ld']);
        self::assertSame('https://example.co.ke/', $f['canonical']);
    }

    public function testStructureFacts(): void
    {
        $f = self::analyze();
        self::assertSame(1, $f['h1_count']);
        self::assertSame('Welcome', $f['h1']);
        self::assertSame(2, $f['images']);
        self::assertSame(1, $f['images_missing_alt']);
        self::assertSame(2, $f['scripts_external']);
        self::assertSame('WordPress 6.4.2', $f['generator']);
        self::assertSame(1, $f['links']['tel']);
        self::assertSame(1, $f['forms']);
    }

    public function testMixedContentOnHttps(): void
    {
        $f = self::analyze();
        self::assertContains('http://insecure.example.com/bad.js', $f['mixed_active']);
        self::assertContains('http://insecure.example.com/logo.png', $f['mixed_passive']);
        self::assertNotEmpty($f['insecure_forms']);
    }

    public function testHttpPageHasNoMixedContent(): void
    {
        $f = self::analyze(self::HTML, 'http://example.co.ke/');
        self::assertSame([], $f['mixed_active']);
        self::assertSame([], $f['mixed_passive']);
    }

    public function testDirectoryListingDetected(): void
    {
        $f = self::analyze('<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1></body></html>');
        self::assertTrue($f['directory_listing']);
    }

    public function testAccessibilityFacts(): void
    {
        $f = self::analyze();
        self::assertFalse($f['main_landmark']);
        self::assertFalse($f['skip_link']);
        self::assertSame(['u'], $f['inputs_unlabeled']);
        self::assertSame([], $f['links_unlabeled']);
    }

    public function testLabeledInputsLandmarkAndIconLinks(): void
    {
        $html = '<html><body><a href="#main">Skip</a><main>'
            . '<form><label for="e">Email</label><input id="e" name="e" type="email"><input name="bare"><input type="hidden" name="h">'
            . '<a href="/icon"><svg></svg></a><a href="/ok"><img src="/i.png" alt="icon"></a>'
            . '</form></main></body></html>';
        $f = self::analyze($html);
        self::assertTrue($f['main_landmark']);
        self::assertTrue($f['skip_link']);
        self::assertSame(['bare'], $f['inputs_unlabeled']);
        self::assertSame(['/icon'], $f['links_unlabeled']);
    }
}

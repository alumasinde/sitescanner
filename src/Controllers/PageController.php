<?php

declare(strict_types=1);

namespace SiteScanner\Controllers;

use SiteScanner\Http\NotFound;
use SiteScanner\Http\Request;
use SiteScanner\Http\Response;
use SiteScanner\Http\Security;
use SiteScanner\Scanner\ScanService;
use SiteScanner\Support\Config;
use SiteScanner\Support\Ulid;
use SiteScanner\Support\View;

/**
 * Serves the single-page app shell. Report pages get server-side meta tags
 * (for WhatsApp / social link previews) and the report embedded as JSON,
 * so a shared link renders instantly without an extra request.
 */
final class PageController
{
    public function home(Request $request): Response
    {
        return $this->shell($request, [
            'title' => Config::str('APP_NAME', 'AlbaTech SiteScanner') . ' — Free website security & health check',
            'description' => 'Free website check for businesses: SSL certificate, security headers, email spoofing protection (SPF/DMARC), SEO and speed, explained in plain language with step-by-step fixes.',
        ]);
    }

    public function about(Request $request): Response
    {
        return $this->shell($request, [
            'title' => 'How the scanner works — ' . Config::str('APP_NAME', 'AlbaTech SiteScanner'),
            'description' => 'What we check, how scoring works, and how site owners can opt out.',
        ]);
    }

    public function report(Request $request): Response
    {
        $id = strtoupper($request->params['id'] ?? '');
        if (!Ulid::isValid($id)) {
            throw new NotFound();
        }
        $scan = (new ScanService())->get($id);
        if ($scan === null) {
            throw new NotFound();
        }
        $report = $scan['report'];
        $title = $report !== null
            ? sprintf('%s scored %s (%d/100) — %s', $scan['host'], $report['grade'], $report['score'], Config::str('APP_NAME', 'AlbaTech SiteScanner'))
            : 'Scanning ' . $scan['host'] . '…';
        return $this->shell($request, [
            'title' => $title,
            'description' => $report['summary'] ?? 'Website security and health report for ' . $scan['host'],
            'scan' => $scan,
            'noindex' => true,
        ]);
    }

    /** @param array<string,mixed> $page */
    private function shell(Request $request, array $page): Response
    {
        $boot = [
            'csrf' => Security::csrfToken($request),
            'scan' => $page['scan'] ?? null,
            'turnstileSiteKey' => Config::str('TURNSTILE_SITE_KEY') ?: null,
            'company' => [
                'name' => Config::str('COMPANY_NAME', 'AlbaTech Solutions'),
                'url' => Config::str('COMPANY_URL', 'https://albatechsolutions.co.ke'),
                'email' => Config::str('CONTACT_EMAIL'),
                'whatsapp' => Config::str('CONTACT_WHATSAPP'),
            ],
            'appName' => Config::str('APP_NAME', 'AlbaTech SiteScanner'),
        ];
        unset($page['scan']);
        $json = json_encode($boot, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        $html = View::render('app.twig', [
            'page' => $page + ['path' => $request->path],
            'boot_json' => $json,
        ]);
        return Response::html($html, 200, ['Cache-Control' => 'no-store']);
    }
}

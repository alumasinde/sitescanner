<?php

declare(strict_types=1);

namespace SiteScanner\Controllers;

use SiteScanner\Http\Request;
use SiteScanner\Http\Response;
use SiteScanner\Http\Security;
use SiteScanner\Support\Config;
use SiteScanner\Support\Database;
use SiteScanner\Support\RateLimiter;
use SiteScanner\Support\Ulid;

/**
 * "Get this fixed" requests from the report page.
 */
final class LeadController
{
    public function store(Request $request): Response
    {
        if (!Security::verifyApi($request)) {
            return Response::error('Your session expired. Refresh the page and try again.', 419, 'csrf');
        }
        // Honeypot: real people never fill this hidden field.
        if (trim((string) $request->input('website', '')) !== '') {
            return Response::ok(['received' => true]);
        }
        if (!RateLimiter::hit('lead:ip:' . $request->ipHash(), 5, 3600)) {
            return Response::error('Too many requests. Please try again later or contact us directly.', 429, 'rate_limited');
        }

        $name = trim(mb_substr((string) $request->input('name', ''), 0, 120));
        $email = trim(mb_substr((string) $request->input('email', ''), 0, 190));
        $phone = trim(mb_substr((string) $request->input('phone', ''), 0, 40));
        $message = trim(mb_substr((string) $request->input('message', ''), 0, 3000));
        $scanId = strtoupper((string) $request->input('scan_id', ''));

        $errors = [];
        if (mb_strlen($name) < 2) {
            $errors['name'] = 'Please enter your name.';
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errors['email'] = 'Please enter a valid email address.';
        }
        if ($phone !== '' && !preg_match('/^\+?[0-9 ()-]{7,20}$/', $phone)) {
            $errors['phone'] = 'Please enter a valid phone number.';
        }
        if ($errors !== []) {
            return Response::json(['ok' => false, 'error' => ['code' => 'validation', 'message' => 'Please check the form.', 'fields' => $errors]], 422);
        }

        $host = null;
        if (Ulid::isValid($scanId)) {
            $host = Database::one('SELECT host FROM scans WHERE id = ?', [$scanId])['host'] ?? null;
        } else {
            $scanId = null;
        }
        Database::run(
            'INSERT INTO leads (scan_id, host, name, email, phone, message, ip_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())',
            [$host !== null ? $scanId : null, $host, $name, $email, $phone ?: null, $message ?: null, $request->ipHash()]
        );

        self::notify($name, $email, $phone, $message, $host, $host !== null ? $scanId : null);
        return Response::ok(['received' => true], 201);
    }

    private static function notify(string $name, string $email, string $phone, string $message, ?string $host, ?string $scanId): void
    {
        $to = Config::str('LEAD_NOTIFY_EMAIL');
        if ($to === '' || !function_exists('mail')) {
            return;
        }
        $clean = static fn (string $s): string => str_replace(["\r", "\n"], ' ', $s);
        $report = $scanId !== null ? rtrim(Config::str('APP_URL'), '/') . '/r/' . $scanId : '-';
        $body = "New SiteScanner lead\n\nName: {$name}\nEmail: {$email}\nPhone: " . ($phone ?: '-') .
            "\nWebsite: " . ($host ?? '-') . "\nReport: {$report}\n\nMessage:\n" . ($message ?: '-') . "\n";
        $from = Config::str('MAIL_FROM', 'no-reply@' . (parse_url(Config::str('APP_URL'), PHP_URL_HOST) ?: 'localhost'));
        $headers = 'From: ' . $clean($from) . "\r\nReply-To: " . $clean($email) . "\r\nContent-Type: text/plain; charset=UTF-8";
        @mail($to, 'New website fix request: ' . $clean($host ?? $name), $body, $headers);
    }
}

<?php

declare(strict_types=1);

namespace SiteScanner\Http;

use SiteScanner\Support\Config;
use SiteScanner\Support\Settings;

/**
 * Sessions, CSRF and our own security headers. The scanner must score well on itself.
 */
final class Security
{
    private static ?string $nonce = null;

    /** One nonce per request, shared between the CSP header and inline scripts. */
    public static function cspNonce(): string
    {
        return self::$nonce ??= bin2hex(random_bytes(16));
    }

    public static function startSession(Request $request): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }
        session_name('ss_sid');
        session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'secure' => $request->isHttps(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        session_start();
    }

    /** Returns the CSRF token and releases the session lock (parallel API calls must not queue). */
    public static function csrfToken(Request $request): string
    {
        self::startSession($request);
        if (empty($_SESSION['csrf'])) {
            $_SESSION['csrf'] = bin2hex(random_bytes(32));
        }
        $token = (string) $_SESSION['csrf'];
        session_write_close();
        return $token;
    }

    /**
     * Validates state-changing API calls: same-origin + double-submitted token.
     */
    public static function verifyApi(Request $request): bool
    {
        $site = $request->header('Sec-Fetch-Site');
        if ($site !== null && !in_array($site, ['same-origin', 'none'], true)) {
            return false;
        }
        $origin = $request->header('Origin');
        if ($origin !== null && $origin !== 'null') {
            $originHost = parse_url($origin, PHP_URL_HOST);
            $host = strtolower(explode(':', (string) ($_SERVER['HTTP_HOST'] ?? ''))[0]);
            if (!is_string($originHost) || strtolower($originHost) !== $host) {
                return false;
            }
        }
        $sent = (string) $request->header('X-CSRF-Token');
        if ($sent === '') {
            return false;
        }
        self::startSession($request);
        $expected = (string) ($_SESSION['csrf'] ?? '');
        session_write_close();
        return $expected !== '' && hash_equals($expected, $sent);
    }

    public static function sendHeaders(Request $request): void
    {
        if (headers_sent()) {
            return;
        }
        $scriptSrc = "'self' 'nonce-" . self::cspNonce() . "'";
        $frameSrc = "'none'";
        $connectSrc = "'self'";
        $imgSrc = "'self' data:";
        if (Config::str('TURNSTILE_SITE_KEY') !== '') {
            $scriptSrc .= ' https://challenges.cloudflare.com';
            $frameSrc = 'https://challenges.cloudflare.com';
        }
        // Analytics snippets are only injected when these IDs are configured.
        if (Settings::get('GA4_MEASUREMENT_ID') !== '' || Settings::get('GTM_CONTAINER_ID') !== '') {
            $scriptSrc .= ' https://www.googletagmanager.com';
            $connectSrc .= ' https://*.google-analytics.com https://*.analytics.google.com https://*.googletagmanager.com https://*.g.doubleclick.net';
            $imgSrc .= ' https://*.google-analytics.com https://*.googletagmanager.com https://*.g.doubleclick.net https://*.google.com';
        }
        if (Settings::get('GTM_CONTAINER_ID') !== '') {
            $frameSrc = 'https://www.googletagmanager.com' . ($frameSrc !== "'none'" ? ' ' . $frameSrc : '');
        }
        $csp = implode('; ', [
            "default-src 'self'",
            "script-src {$scriptSrc}",
            "style-src 'self'",
            "img-src {$imgSrc}",
            "font-src 'self'",
            "connect-src {$connectSrc}",
            "frame-src {$frameSrc}",
            "object-src 'none'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
        ]);
        header('Content-Security-Policy: ' . $csp);
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()');
        header('Cross-Origin-Opener-Policy: same-origin');
        header('Cross-Origin-Resource-Policy: same-origin');
        if ($request->isHttps()) {
            header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        }
        header_remove('X-Powered-By');
    }
}

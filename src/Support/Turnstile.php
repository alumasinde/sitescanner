<?php

declare(strict_types=1);

namespace SiteScanner\Support;

/**
 * Optional Cloudflare Turnstile check. Enabled when TURNSTILE_SECRET_KEY is set.
 */
final class Turnstile
{
    public static function enabled(): bool
    {
        return Config::str('TURNSTILE_SECRET_KEY') !== '';
    }

    public static function verify(string $token, string $ip): bool
    {
        $secret = Config::str('TURNSTILE_SECRET_KEY');
        if ($secret === '') {
            return true;
        }
        if ($token === '' || strlen($token) > 2048) {
            return false;
        }
        $ch = curl_init('https://challenges.cloudflare.com/turnstile/v0/siteverify');
        $opts = [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => http_build_query(['secret' => $secret, 'response' => $token, 'remoteip' => $ip]),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 8,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        ];
        $ca = Config::str('CA_BUNDLE');
        if ($ca !== '' && is_file($ca)) {
            $opts[CURLOPT_CAINFO] = $ca;
        }
        curl_setopt_array($ch, $opts);
        $body = curl_exec($ch);
        if ($body === false) {
            error_log('[sitescanner] Turnstile verification request failed: ' . curl_error($ch));
        }
        curl_close($ch);
        $data = is_string($body) ? json_decode($body, true) : null;
        return is_array($data) && ($data['success'] ?? false) === true;
    }
}

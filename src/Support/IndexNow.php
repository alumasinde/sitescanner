<?php

declare(strict_types=1);

namespace SiteScanner\Support;

/**
 * IndexNow: tells Bing, Yandex and other participating engines that URLs
 * changed so they crawl them sooner. Google does not take part; for Google the
 * Search Console verification + sitemap is the (manual) path.
 *
 * The protocol needs a random key hosted at https://host/{key}.txt. The key is
 * generated once and stored in settings (or INDEXNOW_KEY in .env).
 */
final class IndexNow
{
    private const ENDPOINT = 'https://api.indexnow.org/indexnow';

    /** The verification key: configured, or generated once and saved. */
    public static function key(): string
    {
        $key = Settings::get('INDEXNOW_KEY');
        if (preg_match('/^[a-zA-Z0-9]{8,128}$/', $key)) {
            return $key;
        }
        $key = bin2hex(random_bytes(16));
        try {
            Settings::set('INDEXNOW_KEY', $key);
        } catch (\Throwable) {
            return ''; // settings table missing: admin must run migrations
        }
        return $key;
    }

    /** Public URLs we want engines to know about (same set as the sitemap). */
    public static function urls(): array
    {
        $base = rtrim(Config::str('APP_URL'), '/');
        if ($base === '') {
            return [];
        }
        return array_merge(
            [$base . '/', $base . '/keywords', $base . '/about'],
            array_map(static fn (string $p): string => $base . $p, CheckPages::paths())
        );
    }

    /**
     * POST the URL list to the IndexNow endpoint.
     * @return array{ok:bool,message:string}
     */
    public static function submit(?array $urls = null): array
    {
        $urls = $urls ?? self::urls();
        $key = self::key();
        $host = (string) parse_url(Config::str('APP_URL'), PHP_URL_HOST);
        if ($key === '' || $host === '' || $urls === []) {
            return ['ok' => false, 'message' => 'Set APP_URL and run migrations first.'];
        }
        $payload = json_encode([
            'host' => $host,
            'key' => $key,
            'keyLocation' => 'https://' . $host . '/' . $key . '.txt',
            'urlList' => $urls,
        ]);
        $ch = curl_init(self::ENDPOINT);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $payload,
            CURLOPT_HTTPHEADER => ['Content-Type: application/json; charset=utf-8'],
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 10,
        ]);
        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($body === false) {
            return ['ok' => false, 'message' => 'IndexNow request failed: ' . $err];
        }
        // 200 = accepted, 202 = accepted pending key check; 4xx mean a bad request.
        $ok = $status === 200 || $status === 202;
        return ['ok' => $ok, 'message' => $ok
            ? 'Submitted ' . count($urls) . ' URLs to IndexNow (Bing, Yandex & co).'
            : 'IndexNow answered HTTP ' . $status . ': ' . mb_substr((string) $body, 0, 200)];
    }
}

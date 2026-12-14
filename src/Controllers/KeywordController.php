<?php

declare(strict_types=1);

namespace SiteScanner\Controllers;

use SiteScanner\Http\Request;
use SiteScanner\Http\Response;
use SiteScanner\Http\Security;
use SiteScanner\Scanner\InvalidTarget;
use SiteScanner\Scanner\Keywords\KeywordService;
use SiteScanner\Scanner\Net\Doh;
use SiteScanner\Scanner\Net\HttpClient;
use SiteScanner\Scanner\ScanRepository;
use SiteScanner\Scanner\Target;
use SiteScanner\Support\Config;
use SiteScanner\Support\RateLimiter;
use SiteScanner\Support\Turnstile;

final class KeywordController
{
    public function analyze(Request $request): Response
    {
        if (!Security::verifyApi($request)) {
            return Response::error('Your session expired. Refresh the page and try again.', 419, 'csrf');
        }
        $url = trim($request->str('url'));

        // Validate and honour the opt-out list before spending any quota.
        try {
            $target = Target::parse($url);
        } catch (InvalidTarget $e) {
            return Response::error($e->getMessage(), 422, 'invalid_target');
        }
        if ((new ScanRepository())->isBlocked($target->host, $target->apex)) {
            return Response::error('The owner of this domain has asked us not to scan it.', 422, 'invalid_target');
        }

        if (Turnstile::enabled() && !Turnstile::verify($request->str('turnstile'), $request->ip())) {
            return Response::error('Please complete the "I am human" check.', 422, 'captcha');
        }

        $perHour = Config::int('RATE_LIMIT_KEYWORDS_PER_HOUR', 5);
        if (!RateLimiter::hit('kw:ip:' . $request->ipHash(), $perHour, 3600)) {
            $mins = (int) ceil(RateLimiter::retryAfter(3600) / 60);
            return Response::error("You've reached the limit of {$perHour} keyword checks per hour. Try again in {$mins} minutes.", 429, 'rate_limited', ['Retry-After' => (string) RateLimiter::retryAfter(3600)]);
        }
        // Each analysis sends ~11 search queries from the server's IP. A global cap
        // keeps the search engines from blocking that IP when traffic spikes.
        if (!RateLimiter::hit('kw:global', Config::int('RATE_LIMIT_KEYWORDS_GLOBAL_PER_HOUR', 60), 3600)) {
            return Response::error('The keyword tool is very busy right now. Please try again shortly.', 503, 'busy');
        }

        @set_time_limit(75);
        try {
            $doh = new Doh(Config::int('SCANNER_DNS_TIMEOUT', 5));
            $data = (new KeywordService(new HttpClient($doh)))->analyze($target->host);
        } catch (InvalidTarget $e) {
            return Response::error($e->getMessage(), 422, 'invalid_target');
        } catch (\Throwable $e) {
            error_log('[sitescanner] keyword analysis failed: ' . $e->getMessage());
            return Response::error('The keyword analysis could not finish. Please try again shortly.', 502, 'analysis_failed');
        }
        if (isset($data['error'])) {
            return Response::error((string) $data['error'], 502, 'unreachable');
        }
        return Response::ok($data);
    }
}

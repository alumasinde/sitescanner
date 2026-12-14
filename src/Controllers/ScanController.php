<?php

declare(strict_types=1);

namespace SiteScanner\Controllers;

use SiteScanner\Http\Request;
use SiteScanner\Http\Response;
use SiteScanner\Http\Security;
use SiteScanner\Scanner\InvalidTarget;
use SiteScanner\Scanner\ScanService;
use SiteScanner\Support\Config;
use SiteScanner\Support\RateLimiter;
use SiteScanner\Support\Turnstile;
use SiteScanner\Support\Ulid;

final class ScanController
{
    private ScanService $service;

    public function __construct()
    {
        $this->service = new ScanService();
    }

    public function create(Request $request): Response
    {
        if (!Security::verifyApi($request)) {
            return Response::error('Your session expired. Refresh the page and try again.', 419, 'csrf');
        }
        $url = trim($request->str('url'));

        if (Turnstile::enabled() && !Turnstile::verify($request->str('turnstile'), $request->ip())) {
            return Response::error('Please complete the "I am human" check.', 422, 'captcha');
        }

        $perHour = Config::int('RATE_LIMIT_SCANS_PER_HOUR', 10);
        if (!RateLimiter::hit('scan:ip:' . $request->ipHash(), $perHour, 3600)) {
            $mins = (int) ceil(RateLimiter::retryAfter(3600) / 60);
            return Response::error("You've reached the limit of {$perHour} scans per hour. Try again in {$mins} minutes.", 429, 'rate_limited', ['Retry-After' => (string) RateLimiter::retryAfter(3600)]);
        }
        if (!RateLimiter::hit('scan:global', Config::int('RATE_LIMIT_GLOBAL_PER_HOUR', 400), 3600)) {
            return Response::error('The scanner is very busy right now. Please try again shortly.', 503, 'busy');
        }

        try {
            $result = $this->service->create($url, $request->ipHash());
        } catch (InvalidTarget $e) {
            return Response::error($e->getMessage(), 422, 'invalid_target');
        }
        $view = $this->service->get($result['id']);
        return Response::ok(['cached' => $result['cached'], 'scan' => $view], $result['cached'] ? 200 : 201);
    }

    public function collect(Request $request): Response
    {
        if (!Security::verifyApi($request)) {
            return Response::error('Your session expired. Refresh the page and try again.', 419, 'csrf');
        }
        $id = strtoupper($request->params['id'] ?? '');
        if (!Ulid::isValid($id)) {
            return Response::error('Scan not found.', 404, 'not_found');
        }
        try {
            return Response::ok($this->service->collect($id, $request->params['collector'] ?? ''));
        } catch (\OutOfBoundsException) {
            return Response::error('Scan not found.', 404, 'not_found');
        } catch (\InvalidArgumentException $e) {
            return Response::error($e->getMessage(), 422, 'invalid');
        }
    }

    public function finalize(Request $request): Response
    {
        if (!Security::verifyApi($request)) {
            return Response::error('Your session expired. Refresh the page and try again.', 419, 'csrf');
        }
        $id = strtoupper($request->params['id'] ?? '');
        if (!Ulid::isValid($id)) {
            return Response::error('Scan not found.', 404, 'not_found');
        }
        try {
            return Response::ok($this->service->finalize($id));
        } catch (\OutOfBoundsException) {
            return Response::error('Scan not found.', 404, 'not_found');
        }
    }

    public function show(Request $request): Response
    {
        $id = strtoupper($request->params['id'] ?? '');
        $scan = Ulid::isValid($id) ? $this->service->get($id) : null;
        if ($scan === null) {
            return Response::error('Scan not found.', 404, 'not_found');
        }
        return Response::ok($scan);
    }
}

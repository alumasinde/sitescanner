<?php

declare(strict_types=1);

namespace SiteScanner;

use SiteScanner\Controllers\AdminController;
use SiteScanner\Controllers\KeywordController;
use SiteScanner\Controllers\LeadController;
use SiteScanner\Controllers\PageController;
use SiteScanner\Controllers\ScanController;
use SiteScanner\Http\NotFound;
use SiteScanner\Http\Request;
use SiteScanner\Http\Response;
use SiteScanner\Http\Router;
use SiteScanner\Http\Security;
use SiteScanner\Support\Config;
use SiteScanner\Support\View;

final class App
{
    public static function run(string $root): void
    {
        Config::boot($root);
        ini_set('display_errors', Config::isDebug() ? '1' : '0');
        error_reporting(E_ALL);

        $request = Request::capture();
        Security::sendHeaders($request);

        try {
            $response = self::router()->dispatch($request);
        } catch (NotFound) {
            $response = str_starts_with($request->path, '/api/')
                ? Response::error('Not found.', 404, 'not_found')
                : Response::html(View::render('error.twig', ['code' => 404, 'message' => "We couldn't find that page."]), 404);
        } catch (\Throwable $e) {
            error_log('[sitescanner] ' . $e::class . ': ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
            $message = Config::isDebug() ? $e->getMessage() : 'Something went wrong on our side. Please try again.';
            try {
                $response = str_starts_with($request->path, '/api/')
                    ? Response::error($message, 500, 'server_error')
                    : Response::html(View::render('error.twig', ['code' => 500, 'message' => $message]), 500);
            } catch (\Throwable) {
                $response = new Response('Server error', 500, ['Content-Type' => 'text/plain']);
            }
        }
        $response->send();
    }

    private static function router(): Router
    {
        $r = new Router();
        $pages = new PageController();
        $r->get('/', [$pages, 'home']);
        $r->get('/about', [$pages, 'about']);
        $r->get('/keywords', [$pages, 'keywords']);
        $r->get('/r/{id}', [$pages, 'report']);
        $r->get('/sitemap.xml', [$pages, 'sitemap']);
        $r->get('/check/{slug}', [$pages, 'check']);
        $r->get('/{key}.txt', [$pages, 'indexNowKey']);

        $r->post('/api/scans', static fn (Request $q) => (new ScanController())->create($q));
        $r->get('/api/scans/{id}', static fn (Request $q) => (new ScanController())->show($q));
        $r->post('/api/scans/{id}/collect/{collector}', static fn (Request $q) => (new ScanController())->collect($q));
        $r->post('/api/scans/{id}/finalize', static fn (Request $q) => (new ScanController())->finalize($q));
        $r->post('/api/leads', static fn (Request $q) => (new LeadController())->store($q));
        $r->post('/api/keywords', static fn (Request $q) => (new KeywordController())->analyze($q));

        $admin = new AdminController();
        $r->get('/admin/login', [$admin, 'loginForm']);
        $r->post('/admin/login', [$admin, 'login']);
        $r->post('/admin/logout', [$admin, 'logout']);
        $r->get('/admin', [$admin, 'dashboard']);
        $r->post('/admin/migrate', [$admin, 'migrate']);
        $r->post('/admin/leads/{id}', [$admin, 'updateLead']);
        $r->post('/admin/blocklist', [$admin, 'block']);
        $r->post('/admin/blocklist/remove', [$admin, 'unblock']);
        $r->get('/admin/seo', [$admin, 'seoForm']);
        $r->post('/admin/seo', [$admin, 'seoSave']);
        return $r;
    }
}

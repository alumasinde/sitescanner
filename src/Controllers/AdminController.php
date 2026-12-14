<?php

declare(strict_types=1);

namespace SiteScanner\Controllers;

use SiteScanner\Database\Migrator;
use SiteScanner\Http\Request;
use SiteScanner\Http\Response;
use SiteScanner\Http\Security;
use SiteScanner\Scanner\InvalidTarget;
use SiteScanner\Scanner\Target;
use SiteScanner\Support\Config;
use SiteScanner\Support\Database;
use SiteScanner\Support\IndexNow;
use SiteScanner\Support\RateLimiter;
use SiteScanner\Support\Settings;
use SiteScanner\Support\View;

/**
 * Minimal admin: leads, recent scans, opt-out list. Password from ADMIN_PASSWORD_HASH.
 */
final class AdminController
{
    public function loginForm(Request $request): Response
    {
        if ($this->isAuthed($request)) {
            return Response::redirect('/admin');
        }
        return $this->render($request, 'admin/login.twig', ['error' => null]);
    }

    public function login(Request $request): Response
    {
        if (!$this->checkForm($request)) {
            return $this->render($request, 'admin/login.twig', ['error' => 'Session expired, try again.'], 419);
        }
        if (!RateLimiter::hit('admin-login:' . $request->ipHash(), 8, 900)) {
            return $this->render($request, 'admin/login.twig', ['error' => 'Too many attempts. Wait 15 minutes.'], 429);
        }
        $hash = Config::str('ADMIN_PASSWORD_HASH');
        $expectedEmail = strtolower(Config::str('ADMIN_EMAIL') ?: Config::str('CONTACT_EMAIL'));
        $email = strtolower(trim((string) ($_POST['email'] ?? '')));
        $password = (string) ($_POST['password'] ?? '');
        $emailOk = $expectedEmail !== '' && hash_equals($expectedEmail, $email);
        $passOk = $hash !== '' && password_verify($password, $hash);
        if (!$emailOk || !$passOk) {
            usleep(random_int(200_000, 500_000));
            return $this->render($request, 'admin/login.twig', ['error' => $hash === '' ? 'Admin login is disabled. Set ADMIN_PASSWORD_HASH in .env.' : 'Wrong email or password.'], 401);
        }
        Security::startSession($request);
        session_regenerate_id(true);
        $_SESSION['admin'] = time();
        $_SESSION['admin_email'] = $email;
        session_write_close();
        return Response::redirect('/admin');
    }

    public function logout(Request $request): Response
    {
        if ($this->checkForm($request)) {
            Security::startSession($request);
            unset($_SESSION['admin']);
            session_regenerate_id(true);
            session_write_close();
        }
        return Response::redirect('/admin/login');
    }

    public function dashboard(Request $request): Response
    {
        if (!$this->isAuthed($request)) {
            return Response::redirect('/admin/login');
        }
        $stats = Database::one(
            "SELECT
                (SELECT COUNT(*) FROM scans WHERE created_at > UTC_TIMESTAMP() - INTERVAL 1 DAY) AS scans_24h,
                (SELECT COUNT(*) FROM scans WHERE created_at > UTC_TIMESTAMP() - INTERVAL 30 DAY) AS scans_30d,
                (SELECT COUNT(*) FROM leads WHERE status = 'new') AS leads_new,
                (SELECT COUNT(*) FROM leads) AS leads_total,
                (SELECT ROUND(AVG(score)) FROM scans WHERE status = 'done' AND created_at > UTC_TIMESTAMP() - INTERVAL 30 DAY) AS avg_score"
        );
        return $this->render($request, 'admin/dashboard.twig', [
            'admin_email' => $this->adminEmail($request),
            'stats' => $stats,
            'leads' => Database::all('SELECT * FROM leads ORDER BY created_at DESC LIMIT 100'),
            'scans' => Database::all("SELECT id, host, status, score, grade, created_at, duration_ms FROM scans ORDER BY created_at DESC LIMIT 100"),
            'blocklist' => Database::all('SELECT * FROM blocklist ORDER BY created_at DESC'),
            'pending_migrations' => Migrator::default()->pending(),
            'flash' => $_GET['m'] ?? null,
        ]);
    }

    /** Runs pending migrations from the browser (for hosting without SSH). Never rolls back. */
    public function migrate(Request $request): Response
    {
        if (!$this->isAuthed($request) || !$this->checkForm($request)) {
            return Response::redirect('/admin/login');
        }
        $ran = Migrator::default()->migrate();
        return Response::redirect('/admin?m=' . rawurlencode($ran === [] ? 'Nothing to migrate' : 'Ran ' . count($ran) . ' migration(s)'));
    }

    public function updateLead(Request $request): Response
    {
        if (!$this->isAuthed($request) || !$this->checkForm($request)) {
            return Response::redirect('/admin/login');
        }
        $status = (string) ($_POST['status'] ?? '');
        if (in_array($status, ['new', 'contacted', 'won', 'lost'], true)) {
            Database::run('UPDATE leads SET status = ? WHERE id = ?', [$status, (int) ($request->params['id'] ?? 0)]);
        }
        return Response::redirect('/admin?m=Lead+updated#leads');
    }

    public function block(Request $request): Response
    {
        if (!$this->isAuthed($request) || !$this->checkForm($request)) {
            return Response::redirect('/admin/login');
        }
        try {
            $t = Target::parse((string) ($_POST['host'] ?? ''));
        } catch (InvalidTarget $e) {
            return Response::redirect('/admin?m=' . rawurlencode($e->getMessage()) . '#blocklist');
        }
        Database::run(
            'INSERT INTO blocklist (host, reason, created_at) VALUES (?, ?, UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE reason = VALUES(reason)',
            [$t->apex, mb_substr(trim((string) ($_POST['reason'] ?? '')), 0, 255) ?: null]
        );
        return Response::redirect('/admin?m=' . rawurlencode($t->apex . ' blocked') . '#blocklist');
    }

    public function unblock(Request $request): Response
    {
        if (!$this->isAuthed($request) || !$this->checkForm($request)) {
            return Response::redirect('/admin/login');
        }
        Database::run('DELETE FROM blocklist WHERE host = ?', [(string) ($_POST['host'] ?? '')]);
        return Response::redirect('/admin?m=Removed#blocklist');
    }

    /** SEO & analytics settings: Search Console token, GA4/GTM IDs, IndexNow. */
    public function seoForm(Request $request): Response
    {
        if (!$this->isAuthed($request)) {
            return Response::redirect('/admin/login');
        }
        return $this->render($request, 'admin/seo.twig', $this->seoData($request) + ['flash' => $_GET['m'] ?? null]);
    }

    public function seoSave(Request $request): Response
    {
        if (!$this->isAuthed($request) || !$this->checkForm($request)) {
            return Response::redirect('/admin/login');
        }
        $action = (string) ($_POST['action'] ?? 'save');
        if ($action === 'regenerate') {
            Settings::set('INDEXNOW_KEY', bin2hex(random_bytes(16)));
            return Response::redirect('/admin/seo?m=' . rawurlencode('New IndexNow key generated. The key file moved with it.'));
        }
        if ($action === 'ping') {
            $r = IndexNow::submit();
            return Response::redirect('/admin/seo?m=' . rawurlencode($r['message']));
        }

        $errors = [];
        $rules = [
            'GA4_MEASUREMENT_ID' => ['/^G-[A-Z0-9]+$/i', 'GA4 IDs look like G-XXXXXXXXXX'],
            'GTM_CONTAINER_ID' => ['/^GTM-[A-Z0-9]+$/i', 'GTM IDs look like GTM-XXXXXXX'],
            'GSC_VERIFICATION' => ['/^[\w+\/=-]{10,200}$/', 'Paste the content value of the google-site-verification meta tag'],
        ];
        foreach ($rules as $key => [$pattern, $hint]) {
            $value = trim((string) ($_POST[$key] ?? ''));
            if ($value !== '' && !preg_match($pattern, $value)) {
                $errors[] = $key . ': ' . $hint;
                continue;
            }
            Settings::set($key, $value);
        }
        $m = $errors === [] ? 'Saved.' : implode(' ', $errors);
        return Response::redirect('/admin/seo?m=' . rawurlencode($m));
    }

    /** @return array<string,mixed> */
    private function seoData(Request $request): array
    {
        $base = rtrim(Config::str('APP_URL'), '/');
        $key = IndexNow::key();
        return [
            'admin_email' => $this->adminEmail($request),
            'stats' => Database::one("SELECT COUNT(*) AS leads_new FROM leads WHERE status = 'new'"),
            'pending_migrations' => Migrator::default()->pending(),
            'seo' => [
                'GA4_MEASUREMENT_ID' => Settings::get('GA4_MEASUREMENT_ID'),
                'GTM_CONTAINER_ID' => Settings::get('GTM_CONTAINER_ID'),
                'GSC_VERIFICATION' => Settings::get('GSC_VERIFICATION'),
            ],
            'indexnow' => [
                'key' => $key,
                'key_url' => $key !== '' && $base !== '' ? $base . '/' . $key . '.txt' : '',
                'urls' => IndexNow::urls(),
            ],
        ];
    }

    private function isAuthed(Request $request): bool
    {
        Security::startSession($request);
        $ok = isset($_SESSION['admin']) && (time() - (int) $_SESSION['admin']) < 8 * 3600;
        session_write_close();
        return $ok;
    }

    private function adminEmail(Request $request): string
    {
        Security::startSession($request);
        $email = (string) ($_SESSION['admin_email'] ?? '');
        session_write_close();
        return $email;
    }

    private function checkForm(Request $request): bool
    {
        Security::startSession($request);
        $expected = (string) ($_SESSION['csrf'] ?? '');
        session_write_close();
        $sent = (string) ($_POST['_token'] ?? '');
        return $expected !== '' && hash_equals($expected, $sent);
    }

    /** @param array<string,mixed> $data */
    private function render(Request $request, string $tpl, array $data, int $status = 200): Response
    {
        $data['csrf'] = Security::csrfToken($request);
        return Response::html(View::render($tpl, $data), $status, ['Cache-Control' => 'no-store', 'X-Robots-Tag' => 'noindex']);
    }
}

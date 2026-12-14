<?php

declare(strict_types=1);

namespace SiteScanner\Support;

use Twig\Environment;
use Twig\Loader\FilesystemLoader;

final class View
{
    private static ?Environment $twig = null;

    public static function twig(): Environment
    {
        if (self::$twig === null) {
            $cacheDir = Config::root('storage/cache/twig');
            $useCache = !Config::isDebug() && (is_dir($cacheDir) || @mkdir($cacheDir, 0775, true)) && is_writable($cacheDir);
            self::$twig = new Environment(new FilesystemLoader(Config::root('templates')), [
                'cache' => $useCache ? $cacheDir : false,
                'autoescape' => 'html',
                'strict_variables' => false,
                'debug' => Config::isDebug(),
            ]);
            self::$twig->addGlobal('app', [
                'name' => Config::str('APP_NAME', 'AlbaTech SiteScanner'),
                'company' => Config::str('COMPANY_NAME', 'AlbaTech Solutions'),
                'company_url' => Config::str('COMPANY_URL', 'https://albatechsolutions.co.ke'),
                'url' => rtrim(Config::str('APP_URL', ''), '/'),
                'contact_email' => Config::str('CONTACT_EMAIL', ''),
                'whatsapp' => Config::str('CONTACT_WHATSAPP', ''),
                'asset_version' => Config::str('ASSET_VERSION', '1'),
            ]);
        }
        return self::$twig;
    }

    /** @param array<string,mixed> $data */
    public static function render(string $template, array $data = []): string
    {
        return self::twig()->render($template, $data);
    }
}

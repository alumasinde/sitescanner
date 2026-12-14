<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Collectors;

/**
 * Passive technology fingerprints. Versions are only reported when explicitly observed.
 */
final class TechDetector
{
    /**
     * @param array<string,list<string>> $headers
     * @param list<string> $cookieNames
     * @param list<string> $scriptSrcs
     * @return list<array{name:string,category:string,version:?string,confidence:string,evidence:string}>
     */
    public static function detect(array $headers, array $cookieNames, string $html, array $scriptSrcs, ?string $generator): array
    {
        $found = [];
        $add = static function (string $name, string $category, ?string $version, string $confidence, string $evidence) use (&$found): void {
            $key = strtolower($name);
            if (isset($found[$key])) {
                if ($found[$key]['version'] === null && $version !== null) {
                    $found[$key]['version'] = $version;
                }
                return;
            }
            $found[$key] = ['name' => $name, 'category' => $category, 'version' => $version, 'confidence' => $confidence, 'evidence' => mb_substr($evidence, 0, 120)];
        };
        $h = static fn (string $n): ?string => $headers[$n][0] ?? null;

        // Servers & CDNs
        if (($server = $h('server')) !== null) {
            foreach (['nginx' => 'Nginx', 'apache' => 'Apache', 'litespeed' => 'LiteSpeed', 'microsoft-iis' => 'IIS', 'openresty' => 'OpenResty', 'caddy' => 'Caddy', 'cloudflare' => 'Cloudflare', 'gws' => 'Google Web Server', 'vercel' => 'Vercel', 'netlify' => 'Netlify'] as $needle => $name) {
                if (stripos($server, $needle) !== false) {
                    $ver = preg_match('#' . preg_quote($needle, '#') . '/([\d.]+)#i', $server, $m) ? $m[1] : null;
                    $add($name, in_array($name, ['Cloudflare', 'Vercel', 'Netlify'], true) ? 'CDN / Hosting' : 'Web server', $ver, 'confirmed', 'Server: ' . $server);
                }
            }
        }
        if ($h('cf-ray') !== null) {
            $add('Cloudflare', 'CDN / Hosting', null, 'confirmed', 'cf-ray header');
        }
        if ($h('x-vercel-id') !== null) {
            $add('Vercel', 'CDN / Hosting', null, 'confirmed', 'x-vercel-id header');
        }
        if ($h('x-nf-request-id') !== null) {
            $add('Netlify', 'CDN / Hosting', null, 'confirmed', 'x-nf-request-id header');
        }
        if ($h('x-amz-cf-id') !== null) {
            $add('Amazon CloudFront', 'CDN / Hosting', null, 'confirmed', 'x-amz-cf-id header');
        }
        if ($h('x-served-by') !== null && stripos((string) $h('x-served-by'), 'cache-') === 0) {
            $add('Fastly', 'CDN / Hosting', null, 'likely', 'x-served-by header');
        }
        if ($h('x-litespeed-cache') !== null) {
            $add('LiteSpeed Cache', 'Caching', null, 'confirmed', 'x-litespeed-cache header');
        }
        if ($h('x-github-request-id') !== null) {
            $add('GitHub Pages', 'CDN / Hosting', null, 'confirmed', 'x-github-request-id header');
        }

        // Languages / frameworks
        if (($pb = $h('x-powered-by')) !== null) {
            if (preg_match('#PHP/([\d.]+)#i', $pb, $m)) {
                $add('PHP', 'Language', $m[1], 'confirmed', 'X-Powered-By: ' . $pb);
            } elseif (stripos($pb, 'php') !== false) {
                $add('PHP', 'Language', null, 'confirmed', 'X-Powered-By: ' . $pb);
            }
            if (stripos($pb, 'asp.net') !== false) {
                $add('ASP.NET', 'Framework', null, 'confirmed', 'X-Powered-By: ' . $pb);
            }
            if (stripos($pb, 'express') !== false) {
                $add('Express', 'Framework', null, 'confirmed', 'X-Powered-By: ' . $pb);
            }
            if (stripos($pb, 'next.js') !== false) {
                $add('Next.js', 'Framework', null, 'confirmed', 'X-Powered-By: ' . $pb);
            }
        }
        foreach ($cookieNames as $c) {
            $lc = strtolower($c);
            if ($lc === 'phpsessid') {
                $add('PHP', 'Language', null, 'likely', 'PHPSESSID cookie');
            } elseif ($lc === 'laravel_session' || $lc === 'xsrf-token') {
                $add('Laravel', 'Framework', null, $lc === 'laravel_session' ? 'confirmed' : 'possible', $c . ' cookie');
            } elseif ($lc === 'asp.net_sessionid') {
                $add('ASP.NET', 'Framework', null, 'confirmed', $c . ' cookie');
            } elseif ($lc === 'jsessionid') {
                $add('Java', 'Language', null, 'likely', 'JSESSIONID cookie');
            } elseif (str_starts_with($lc, 'wordpress_') || str_starts_with($lc, 'wp-')) {
                $add('WordPress', 'CMS', null, 'confirmed', $c . ' cookie');
            } elseif ($lc === 'ci_session') {
                $add('CodeIgniter', 'Framework', null, 'likely', 'ci_session cookie');
            } elseif (str_starts_with($lc, '_shopify')) {
                $add('Shopify', 'E-commerce', null, 'confirmed', $c . ' cookie');
            } elseif ($lc === 'woocommerce_items_in_cart' || str_starts_with($lc, 'wp_woocommerce_session')) {
                $add('WooCommerce', 'E-commerce', null, 'confirmed', $c . ' cookie');
            }
        }

        // CMS
        if ($generator !== null) {
            if (preg_match('#WordPress\s*([\d.]+)?#i', $generator, $m)) {
                $add('WordPress', 'CMS', $m[1] ?? null, 'confirmed', 'generator: ' . $generator);
            } elseif (preg_match('#Joomla!?\s*([\d.]+)?#i', $generator, $m)) {
                $add('Joomla', 'CMS', $m[1] ?? null, 'confirmed', 'generator: ' . $generator);
            } elseif (preg_match('#Drupal\s*([\d.]+)?#i', $generator, $m)) {
                $add('Drupal', 'CMS', $m[1] ?? null, 'confirmed', 'generator: ' . $generator);
            } elseif (preg_match('#Wix#i', $generator)) {
                $add('Wix', 'Website builder', null, 'confirmed', 'generator: ' . $generator);
            } elseif (preg_match('#Elementor\s*([\d.]+)?#i', $generator, $m)) {
                $add('Elementor', 'Page builder', $m[1] ?? null, 'confirmed', 'generator: ' . $generator);
            } elseif (preg_match('#WooCommerce\s*([\d.]+)?#i', $generator, $m)) {
                $add('WooCommerce', 'E-commerce', $m[1] ?? null, 'confirmed', 'generator: ' . $generator);
            } else {
                $add(mb_substr($generator, 0, 40), 'Generator', null, 'likely', 'generator: ' . $generator);
            }
        }
        $patterns = [
            ['#/wp-content/|/wp-includes/#', 'WordPress', 'CMS', 'wp-content path'],
            ['#/wp-content/plugins/elementor/#', 'Elementor', 'Page builder', 'elementor plugin path'],
            ['#/wp-content/plugins/woocommerce/#', 'WooCommerce', 'E-commerce', 'woocommerce plugin path'],
            ['#/media/jui/|/components/com_#', 'Joomla', 'CMS', 'Joomla asset path'],
            ['#/sites/default/files/|Drupal\.settings#', 'Drupal', 'CMS', 'Drupal asset path'],
            ['#cdn\.shopify\.com#', 'Shopify', 'E-commerce', 'cdn.shopify.com'],
            ['#static\.wixstatic\.com|parastorage\.com#', 'Wix', 'Website builder', 'Wix static assets'],
            ['#static1\.squarespace\.com|squarespace-cdn#', 'Squarespace', 'Website builder', 'Squarespace assets'],
            ['#webflow\.(?:js|com)#', 'Webflow', 'Website builder', 'Webflow assets'],
            ['#id="__NEXT_DATA__"#', 'Next.js', 'Framework', '__NEXT_DATA__ script'],
            ['#window\.__NUXT__|/_nuxt/#', 'Nuxt', 'Framework', 'Nuxt assets'],
            ['#data-reactroot|react-dom(?:\.production)?(?:\.min)?\.js#', 'React', 'JavaScript library', 'React markers'],
            ['#ng-version="#', 'Angular', 'Framework', 'ng-version attribute'],
            ['#googletagmanager\.com/gtm\.js|GTM-[A-Z0-9]+#', 'Google Tag Manager', 'Analytics', 'GTM snippet'],
            ['#googletagmanager\.com/gtag/js|google-analytics\.com/(?:analytics|ga)\.js#', 'Google Analytics', 'Analytics', 'gtag/analytics.js'],
            ['#connect\.facebook\.net/[^"\']+/fbevents\.js#', 'Meta Pixel', 'Analytics', 'fbevents.js'],
            ['#static\.hotjar\.com#', 'Hotjar', 'Analytics', 'Hotjar script'],
            ['#embed\.tawk\.to#', 'Tawk.to', 'Live chat', 'tawk.to widget'],
            ['#js\.paystack\.co#', 'Paystack', 'Payments', 'Paystack inline JS'],
            ['#checkout\.flutterwave\.com#', 'Flutterwave', 'Payments', 'Flutterwave checkout'],
            ['#js\.stripe\.com#', 'Stripe', 'Payments', 'Stripe JS'],
            ['#www\.google\.com/recaptcha/#', 'reCAPTCHA', 'Security', 'reCAPTCHA script'],
            ['#challenges\.cloudflare\.com/turnstile#', 'Cloudflare Turnstile', 'Security', 'Turnstile script'],
            ['#fonts\.googleapis\.com#', 'Google Fonts', 'Fonts', 'fonts.googleapis.com'],
            ['#cdn\.tailwindcss\.com|tailwindcss#i', 'Tailwind CSS', 'CSS framework', 'Tailwind reference'],
        ];
        $haystack = mb_substr($html, 0, 600_000);
        foreach ($patterns as [$re, $name, $cat, $ev]) {
            if (preg_match($re, $haystack)) {
                $add($name, $cat, null, 'likely', $ev);
            }
        }

        // Libraries with versions from file names (e.g. jquery-3.6.0.min.js, ?ver=3.7.1)
        foreach ($scriptSrcs as $src) {
            $file = strtolower((string) parse_url($src, PHP_URL_PATH));
            $query = (string) parse_url($src, PHP_URL_QUERY);
            if (preg_match('#jquery[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js$#', $file, $m)) {
                $add('jQuery', 'JavaScript library', $m[1], 'confirmed', basename($file));
            } elseif (preg_match('#/jquery(?:\.min)?\.js$#', $file)) {
                $ver = preg_match('#(?:^|&)ver=(\d+\.\d+(?:\.\d+)?)#', $query, $m) ? $m[1] : null;
                if ($ver === null && preg_match('#/jquery/(\d+\.\d+\.\d+)/#', $file, $m)) {
                    $ver = $m[1];
                }
                $add('jQuery', 'JavaScript library', $ver, $ver !== null ? 'likely' : 'likely', basename($file) . ($query !== '' ? '?' . mb_substr($query, 0, 30) : ''));
            }
            if (preg_match('#bootstrap[@/-]?(\d+\.\d+(?:\.\d+)?)?[^/]*/(?:dist/)?(?:js/)?bootstrap(?:\.bundle)?(?:\.min)?\.js$#', $file, $m) || preg_match('#bootstrap(?:\.bundle)?(?:\.min)?\.js$#', $file)) {
                $add('Bootstrap', 'CSS framework', ($m[1] ?? '') !== '' ? $m[1] : null, 'likely', basename($file));
            }
        }
        if (!isset($found['jquery'])) {
            if (preg_match('#jQuery v(\d+\.\d+\.\d+)#', $haystack, $m)) {
                $add('jQuery', 'JavaScript library', $m[1], 'confirmed', 'inline banner');
            }
        }

        return array_values($found);
    }
}

<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Collectors;

use DOMDocument;
use DOMElement;
use DOMXPath;
use SiteScanner\Scanner\Net\Domain;
use SiteScanner\Scanner\Net\HttpClient;

/**
 * Turns the homepage HTML into facts. The HTML is hostile input: it is only
 * parsed, never stored, and every string we keep is trimmed and length-capped.
 */
final class PageAnalyzer
{
    private const ERROR_SIGNATURES = [
        'PHP error/warning' => '#<b>(?:Fatal error|Warning|Notice|Parse error|Deprecated)</b>:.{0,300}? on line <b>\d+#is',
        'PHP uncaught exception' => '#(?:Uncaught (?:Exception|Error|TypeError)|Stack trace:\s*\#0)#',
        'SQL error' => '#(?:SQLSTATE\[|You have an error in your SQL syntax|mysql_fetch_|mysqli_[a-z_]+\(\) expects)#i',
        'Laravel debug page' => '#(?:Whoops, looks like something went wrong|Illuminate\\\\[A-Za-z]+\\\\)#',
        'Django debug page' => '#(?:You\'re seeing this error because you have <code>DEBUG = True</code>)#',
        'Python traceback' => '#Traceback \(most recent call last\)#',
        'ASP.NET error page' => '#(?:Server Error in \'/\' Application|<title>Runtime Error</title>)#',
        'Database connection error' => '#(?:Error establishing a database connection|Connection refused.{0,40}mysql)#i',
    ];

    private const DEFAULT_PAGES = [
        'Apache default page' => '#(?:Apache2 (?:Ubuntu|Debian) Default Page|<title>Test Page for the Apache)#i',
        'Nginx default page' => '#<title>Welcome to nginx!</title>#i',
        'IIS default page' => '#<title>IIS Windows Server</title>|<title>Internet Information Services</title>#i',
        'cPanel default page' => '#(?:defaultwebpage\.cgi|<title>Default Web Site Page</title>|Future home of something quite cool)#i',
        'LiteSpeed default page' => '#<title>LiteSpeed Web Server</title>#i',
        'Hosting parked page' => '#(?:This domain is parked|domain may be for sale|Buy this domain)#i',
    ];

    /** @return array<string,mixed> */
    public static function analyze(string $html, string $pageUrl): array
    {
        $isHttps = str_starts_with(strtolower($pageUrl), 'https://');
        $pageHost = strtolower((string) parse_url($pageUrl, PHP_URL_HOST));

        $facts = [
            'bytes' => strlen($html),
            'title' => null, 'title_length' => 0,
            'meta_description' => null, 'meta_description_length' => 0,
            'viewport' => null, 'lang' => null, 'canonical' => null, 'robots_meta' => null,
            'h1_count' => 0, 'h1' => null,
            'og' => [], 'twitter_card' => null, 'favicon' => false, 'json_ld' => 0,
            'images' => 0, 'images_missing_alt' => 0,
            'scripts_external' => 0, 'scripts_inline' => 0, 'stylesheets' => 0,
            'script_origins' => [], 'third_party_no_sri' => [], 'third_party_scripts' => 0,
            'mixed_active' => [], 'mixed_passive' => [], 'insecure_forms' => [], 'forms' => 0,
            'links' => ['tel' => 0, 'whatsapp' => 0, 'mailto' => 0, 'social' => []],
            'generator' => null, 'error_signatures' => [], 'default_page' => null,
            'directory_listing' => false, 'word_count' => 0, 'charset' => null,
            'script_srcs' => [], 'parse_ok' => false,
            'inputs_unlabeled' => [], 'links_unlabeled' => [],
            'main_landmark' => false, 'skip_link' => false,
        ];
        if (trim($html) === '') {
            return $facts;
        }

        foreach (self::ERROR_SIGNATURES as $label => $re) {
            if (preg_match($re, $html)) {
                $facts['error_signatures'][] = $label;
            }
        }
        foreach (self::DEFAULT_PAGES as $label => $re) {
            if (preg_match($re, $html)) {
                $facts['default_page'] = $label;
                break;
            }
        }

        $doc = new DOMDocument();
        $prev = libxml_use_internal_errors(true);
        $loaded = $doc->loadHTML('<?xml encoding="UTF-8">' . self::toUtf8($html), LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_COMPACT);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        if (!$loaded) {
            return $facts;
        }
        $facts['parse_ok'] = true;
        $xp = new DOMXPath($doc);

        $text = static fn (?string $s, int $max = 300): ?string => $s === null ? null : mb_substr(trim(preg_replace('/\s+/u', ' ', $s) ?? ''), 0, $max);

        $title = $xp->query('//head/title|//title')->item(0);
        if ($title) {
            $facts['title'] = $text($title->textContent, 200);
            $facts['title_length'] = mb_strlen((string) $facts['title']);
        }
        if ($facts['title'] !== null && preg_match('/^Index of \//i', $facts['title'])) {
            $facts['directory_listing'] = true;
        }

        $html_el = $doc->getElementsByTagName('html')->item(0);
        if ($html_el instanceof DOMElement && $html_el->hasAttribute('lang')) {
            $facts['lang'] = $text($html_el->getAttribute('lang'), 20);
        }

        foreach ($xp->query('//meta') as $m) {
            /** @var DOMElement $m */
            $name = strtolower($m->getAttribute('name'));
            $prop = strtolower($m->getAttribute('property'));
            $content = $m->getAttribute('content');
            if ($m->hasAttribute('charset')) {
                $facts['charset'] = $text($m->getAttribute('charset'), 30);
            }
            switch ($name) {
                case 'description':
                    $facts['meta_description'] = $text($content, 400);
                    $facts['meta_description_length'] = mb_strlen((string) $facts['meta_description']);
                    break;
                case 'viewport':
                    $facts['viewport'] = $text($content, 200);
                    break;
                case 'robots':
                    $facts['robots_meta'] = strtolower((string) $text($content, 100));
                    break;
                case 'generator':
                    $facts['generator'] = $text($content, 100);
                    break;
                case 'twitter:card':
                    $facts['twitter_card'] = $text($content, 50);
                    break;
            }
            if (str_starts_with($prop, 'og:') && count($facts['og']) < 12) {
                $facts['og'][substr($prop, 3)] = $text($content, 300);
            }
        }

        foreach ($xp->query('//link[@rel]') as $l) {
            /** @var DOMElement $l */
            $rel = strtolower($l->getAttribute('rel'));
            $href = trim($l->getAttribute('href'));
            if (preg_match('/\bcanonical\b/', $rel)) {
                $facts['canonical'] = $text($href, 300);
            }
            if (preg_match('/\b(?:icon|apple-touch-icon)\b/', $rel)) {
                $facts['favicon'] = true;
            }
            if (preg_match('/\bstylesheet\b/', $rel)) {
                $facts['stylesheets']++;
                if ($isHttps && stripos($href, 'http://') === 0) {
                    self::push($facts['mixed_active'], $href);
                }
            }
        }

        $h1s = $doc->getElementsByTagName('h1');
        $facts['h1_count'] = $h1s->length;
        if ($h1s->length > 0) {
            $facts['h1'] = $text($h1s->item(0)?->textContent, 150);
        }
        $facts['main_landmark'] = $doc->getElementsByTagName('main')->length > 0
            || $xp->query('//*[@role="main"]')->length > 0;

        foreach ($doc->getElementsByTagName('script') as $s) {
            /** @var DOMElement $s */
            $type = strtolower($s->getAttribute('type'));
            if ($type === 'application/ld+json') {
                $facts['json_ld']++;
                continue;
            }
            $src = trim($s->getAttribute('src'));
            if ($src === '') {
                if ($type === '' || str_contains($type, 'javascript') || $type === 'module') {
                    $facts['scripts_inline']++;
                }
                continue;
            }
            $facts['scripts_external']++;
            $abs = HttpClient::resolveUrl($pageUrl, $src);
            if (count($facts['script_srcs']) < 60) {
                $facts['script_srcs'][] = mb_substr($abs, 0, 300);
            }
            $host = strtolower((string) parse_url($abs, PHP_URL_HOST));
            if ($host !== '' && !in_array($host, $facts['script_origins'], true) && count($facts['script_origins']) < 40) {
                $facts['script_origins'][] = $host;
            }
            if ($isHttps && stripos($src, 'http://') === 0) {
                self::push($facts['mixed_active'], $src);
            }
            if ($host !== '' && $host !== $pageHost && !Domain::sameSite($host, $pageHost)) {
                $facts['third_party_scripts']++;
                if (!$s->hasAttribute('integrity')) {
                    self::push($facts['third_party_no_sri'], $abs, 8);
                }
            }
        }

        foreach (['iframe' => 'src', 'object' => 'data', 'embed' => 'src'] as $tag => $attr) {
            foreach ($doc->getElementsByTagName($tag) as $el) {
                /** @var DOMElement $el */
                $v = trim($el->getAttribute($attr));
                if ($isHttps && stripos($v, 'http://') === 0) {
                    self::push($facts['mixed_active'], $v);
                }
            }
        }

        foreach ($doc->getElementsByTagName('img') as $img) {
            /** @var DOMElement $img */
            $facts['images']++;
            if (!$img->hasAttribute('alt')) {
                $facts['images_missing_alt']++;
            }
            $src = trim($img->getAttribute('src'));
            if ($isHttps && stripos($src, 'http://') === 0) {
                self::push($facts['mixed_passive'], $src);
            }
        }
        foreach (['audio', 'video', 'source'] as $tag) {
            foreach ($doc->getElementsByTagName($tag) as $el) {
                /** @var DOMElement $el */
                $src = trim($el->getAttribute('src'));
                if ($isHttps && stripos($src, 'http://') === 0) {
                    self::push($facts['mixed_passive'], $src);
                }
            }
        }

        foreach ($doc->getElementsByTagName('form') as $f) {
            /** @var DOMElement $f */
            $facts['forms']++;
            $action = trim($f->getAttribute('action'));
            $target = $action === '' ? $pageUrl : HttpClient::resolveUrl($pageUrl, $action);
            if (stripos($target, 'http://') === 0) {
                $hasPassword = false;
                foreach ($f->getElementsByTagName('input') as $in) {
                    /** @var DOMElement $in */
                    if (strtolower($in->getAttribute('type')) === 'password') {
                        $hasPassword = true;
                    }
                }
                self::push($facts['insecure_forms'], ($hasPassword ? '[password] ' : '') . mb_substr($target, 0, 200));
            }
        }

        // Form fields a screen reader cannot name: no <label for>, wrapping
        // <label>, aria-label, aria-labelledby or title.
        $labelFor = [];
        foreach ($xp->query('//label[@for]') as $l) {
            /** @var DOMElement $l */
            $labelFor[trim($l->getAttribute('for'))] = true;
        }
        foreach (['input', 'select', 'textarea'] as $tag) {
            foreach ($doc->getElementsByTagName($tag) as $in) {
                /** @var DOMElement $in */
                $type = strtolower($in->getAttribute('type') ?: 'text');
                if ($tag === 'input' && in_array($type, ['hidden', 'submit', 'button', 'reset', 'image'], true)) {
                    continue;
                }
                $id = trim($in->getAttribute('id'));
                if (($id !== '' && isset($labelFor[$id]))
                    || $in->hasAttribute('aria-label') || $in->hasAttribute('aria-labelledby') || $in->hasAttribute('title')
                    || $xp->query('ancestor::label', $in)->length > 0) {
                    continue;
                }
                $what = trim($in->getAttribute('name')) !== '' ? trim($in->getAttribute('name')) : ($id !== '' ? $id : ($tag === 'input' ? $type : $tag));
                self::push($facts['inputs_unlabeled'], $what !== '' ? $what : $tag, 8);
            }
        }

        $social = [];
        foreach ($doc->getElementsByTagName('a') as $a) {
            /** @var DOMElement $a */
            $href = strtolower(trim($a->getAttribute('href')));
            if (preg_match('/^#(?:main|maincontent|main-content|content|primary|skip)/', $href)) {
                $facts['skip_link'] = true;
            }
            $named = trim($a->textContent) !== '' || trim($a->getAttribute('aria-label')) !== ''
                || $a->hasAttribute('aria-labelledby') || trim($a->getAttribute('title')) !== '';
            if (!$named) {
                foreach ($a->getElementsByTagName('img') as $im) {
                    /** @var DOMElement $im */
                    if (trim($im->getAttribute('alt')) !== '') {
                        $named = true;
                        break;
                    }
                }
            }
            if (!$named) {
                self::push($facts['links_unlabeled'], $href !== '' ? $href : '(no href)', 8);
            }
            if (str_starts_with($href, 'tel:')) {
                $facts['links']['tel']++;
            } elseif (str_starts_with($href, 'mailto:')) {
                $facts['links']['mailto']++;
            } elseif (preg_match('#^(?:https?:)?//(?:wa\.me|api\.whatsapp\.com|chat\.whatsapp\.com|web\.whatsapp\.com)/#', $href) || str_starts_with($href, 'whatsapp:')) {
                $facts['links']['whatsapp']++;
            } elseif (preg_match('#//(?:www\.)?(facebook|instagram|x|twitter|linkedin|tiktok|youtube)\.com/#', $href, $m)) {
                $social[$m[1] === 'twitter' ? 'x' : $m[1]] = true;
            }
        }
        $facts['links']['social'] = array_keys($social);

        $body = $doc->getElementsByTagName('body')->item(0);
        if ($body) {
            foreach (['script', 'style', 'noscript', 'template'] as $tag) {
                $nodes = [];
                foreach ($body->getElementsByTagName($tag) as $n) {
                    $nodes[] = $n;
                }
                foreach ($nodes as $n) {
                    $n->parentNode?->removeChild($n);
                }
            }
            $words = preg_split('/\s+/u', trim($body->textContent)) ?: [];
            $facts['word_count'] = count(array_filter($words, static fn ($w) => preg_match('/\pL/u', $w)));
        }

        return $facts;
    }

    /** @param list<string> $list */
    private static function push(array &$list, string $value, int $max = 10): void
    {
        $value = mb_substr($value, 0, 300);
        if (count($list) < $max && !in_array($value, $list, true)) {
            $list[] = $value;
        }
    }

    private static function toUtf8(string $html): string
    {
        if (mb_check_encoding($html, 'UTF-8')) {
            return $html;
        }
        $converted = @mb_convert_encoding($html, 'UTF-8', 'Windows-1252');
        return is_string($converted) ? $converted : $html;
    }

    /**
     * True when robots directives (meta robots content or X-Robots-Tag values)
     * tell Google not to index the page. Token-based, so values such as
     * "max-image-preview:none" are not mistaken for "none", and user-agent
     * scoped X-Robots-Tag values ("otherbot: noindex") only count for Google/Bing.
     */
    public static function hasNoindex(?string ...$values): bool
    {
        $valueDirectives = ['max-snippet', 'max-image-preview', 'max-video-preview', 'unavailable_after'];
        foreach ($values as $value) {
            $agent = null;
            foreach (explode(',', strtolower((string) $value)) as $token) {
                $token = trim($token);
                if ($token === '') {
                    continue;
                }
                if (preg_match('/^([a-z0-9_*-]+)\s*:\s*(.*)$/', $token, $m) && !in_array($m[1], $valueDirectives, true)) {
                    $agent = $m[1];
                    $token = trim($m[2]);
                }
                if ($agent !== null && !in_array($agent, ['googlebot', 'bingbot', '*'], true)) {
                    continue;
                }
                if (in_array($token, ['noindex', 'none'], true)) {
                    return true;
                }
            }
        }
        return false;
    }
}

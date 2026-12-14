<?php

declare(strict_types=1);

namespace SiteScanner\Http;

use SiteScanner\Support\Config;

final class Request
{
    /** @var array<string,mixed>|null */
    private ?array $json = null;

    /** @param array<string,string> $params */
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        public array $params = [],
    ) {
    }

    public static function capture(): self
    {
        $uri = $_SERVER['REQUEST_URI'] ?? '/';
        $path = parse_url($uri, PHP_URL_PATH) ?: '/';
        // Support installs inside a sub-folder (e.g. /sitescanner/public).
        $base = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '')), '/');
        if ($base !== '' && str_starts_with($path, $base)) {
            $path = substr($path, strlen($base)) ?: '/';
        }
        $path = '/' . trim($path, '/');
        return new self(strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET'), $path);
    }

    public function header(string $name): ?string
    {
        $key = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
        $v = $_SERVER[$key] ?? null;
        if ($v === null && strtolower($name) === 'content-type') {
            $v = $_SERVER['CONTENT_TYPE'] ?? null;
        }
        return $v === null ? null : (string) $v;
    }

    /** @return array<string,mixed> */
    public function json(): array
    {
        if ($this->json === null) {
            $raw = file_get_contents('php://input', false, null, 0, 65536) ?: '';
            $data = json_decode($raw, true);
            $this->json = is_array($data) ? $data : [];
        }
        return $this->json;
    }

    public function input(string $key, mixed $default = null): mixed
    {
        $json = $this->json();
        return $json[$key] ?? $_POST[$key] ?? $_GET[$key] ?? $default;
    }

    /** A scalar input as a string; arrays/objects (e.g. url[]=x) become ''. */
    public function str(string $key): string
    {
        $v = $this->input($key, '');
        return is_scalar($v) ? (string) $v : '';
    }

    public function query(string $key, mixed $default = null): mixed
    {
        return $_GET[$key] ?? $default;
    }

    public function isHttps(): bool
    {
        if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
            return true;
        }
        if (Config::bool('TRUST_PROXY_HEADERS') && strtolower((string) $this->header('X-Forwarded-Proto')) === 'https') {
            return true;
        }
        return (int) ($_SERVER['SERVER_PORT'] ?? 80) === 443;
    }

    public function ip(): string
    {
        if (Config::bool('TRUST_CLOUDFLARE')) {
            $cf = $this->header('CF-Connecting-IP');
            if ($cf !== null && filter_var($cf, FILTER_VALIDATE_IP)) {
                return $cf;
            }
        }
        if (Config::bool('TRUST_PROXY_HEADERS')) {
            $xff = $this->header('X-Forwarded-For');
            if ($xff !== null) {
                $first = trim(explode(',', $xff)[0]);
                if (filter_var($first, FILTER_VALIDATE_IP)) {
                    return $first;
                }
            }
        }
        return (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    }

    /** Stable, non-reversible identifier for the client IP (privacy). */
    public function ipHash(): string
    {
        return substr(hash_hmac('sha256', $this->ip(), Config::appKey()), 0, 32);
    }
}

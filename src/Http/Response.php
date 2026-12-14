<?php

declare(strict_types=1);

namespace SiteScanner\Http;

final class Response
{
    /** @param array<string,string> $headers */
    public function __construct(
        public string $body = '',
        public int $status = 200,
        public array $headers = [],
    ) {
    }

    /** @param array<string,string> $headers */
    public static function html(string $html, int $status = 200, array $headers = []): self
    {
        return new self($html, $status, ['Content-Type' => 'text/html; charset=utf-8'] + $headers);
    }

    /** @param array<string,string> $headers */
    public static function json(mixed $data, int $status = 200, array $headers = []): self
    {
        $body = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) ?: '{}';
        return new self($body, $status, [
            'Content-Type' => 'application/json; charset=utf-8',
            'Cache-Control' => 'no-store',
        ] + $headers);
    }

    public static function ok(mixed $data, int $status = 200): self
    {
        return self::json(['ok' => true, 'data' => $data], $status);
    }

    /** @param array<string,string> $headers */
    public static function error(string $message, int $status = 400, string $code = 'error', array $headers = []): self
    {
        return self::json(['ok' => false, 'error' => ['code' => $code, 'message' => $message]], $status, $headers);
    }

    public static function redirect(string $to, int $status = 302): self
    {
        return new self('', $status, ['Location' => $to]);
    }

    public function send(): void
    {
        if (!headers_sent()) {
            http_response_code($this->status);
            foreach ($this->headers as $name => $value) {
                header($name . ': ' . $value);
            }
        }
        echo $this->body;
    }
}

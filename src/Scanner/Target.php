<?php

declare(strict_types=1);

namespace SiteScanner\Scanner;

use SiteScanner\Scanner\Net\Domain;

/**
 * A normalised scan target: a public DNS hostname (never an IP).
 */
final class Target
{
    private const RESERVED_TLDS = [
        'localhost', 'local', 'internal', 'test', 'invalid', 'example', 'onion', 'lan',
        'home', 'corp', 'intranet', 'arpa', 'localdomain', 'private',
    ];

    private function __construct(
        public readonly string $host,
        public readonly string $apex,
    ) {
    }

    public function isApex(): bool
    {
        return $this->host === $this->apex;
    }

    /** The www / non-www twin of the host, used for consistency checks. */
    public function variant(): ?string
    {
        if (str_starts_with($this->host, 'www.')) {
            return substr($this->host, 4);
        }
        return $this->isApex() ? 'www.' . $this->host : null;
    }

    public static function parse(string $input): self
    {
        $input = trim($input);
        if ($input === '') {
            throw new InvalidTarget('Enter a website address, for example example.co.ke.');
        }
        if (strlen($input) > 2048) {
            throw new InvalidTarget('That address is too long.');
        }
        if (!preg_match('#^[a-z][a-z0-9+.-]*://#i', $input)) {
            $input = 'http://' . $input;
        }
        $parts = parse_url($input);
        if ($parts === false || empty($parts['host'])) {
            throw new InvalidTarget('That does not look like a website address.');
        }
        $scheme = strtolower($parts['scheme'] ?? 'http');
        if (!in_array($scheme, ['http', 'https'], true)) {
            throw new InvalidTarget('Only http and https websites can be scanned.');
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new InvalidTarget('Addresses with usernames or passwords are not allowed.');
        }
        if (isset($parts['port']) && !in_array((int) $parts['port'], [80, 443], true)) {
            throw new InvalidTarget('Only websites on the standard ports (80 and 443) can be scanned.');
        }
        return self::fromHost($parts['host']);
    }

    public static function fromHost(string $host): self
    {
        $host = strtolower(rtrim(trim($host), '.'));
        if (str_starts_with($host, '[') || filter_var($host, FILTER_VALIDATE_IP)) {
            throw new InvalidTarget('Enter a domain name, not an IP address.');
        }
        if (preg_match('/[^\x20-\x7e]/', $host)) {
            if (!function_exists('idn_to_ascii')) {
                throw new InvalidTarget('International domain names are not supported on this server.');
            }
            $ascii = idn_to_ascii($host, IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46);
            if ($ascii === false) {
                throw new InvalidTarget('That domain name is not valid.');
            }
            $host = strtolower($ascii);
        }
        self::assertValidHostname($host);
        return new self($host, Domain::registrable($host));
    }

    public static function assertValidHostname(string $host): void
    {
        if (strlen($host) > 253) {
            throw new InvalidTarget('That domain name is too long.');
        }
        $labels = explode('.', $host);
        if (count($labels) < 2) {
            throw new InvalidTarget('Enter a full domain name, for example example.co.ke.');
        }
        foreach ($labels as $label) {
            if (!preg_match('/^(?!-)[a-z0-9-]{1,63}(?<!-)$/', $label)) {
                throw new InvalidTarget('That domain name contains invalid characters.');
            }
        }
        $tld = end($labels);
        if (!preg_match('/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/', $tld)) {
            throw new InvalidTarget('That domain name does not have a valid ending.');
        }
        if (in_array($tld, self::RESERVED_TLDS, true)) {
            throw new InvalidTarget('Private or reserved domain names cannot be scanned.');
        }
    }
}

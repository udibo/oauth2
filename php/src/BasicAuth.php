<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Form-encoded HTTP Basic credentials for OAuth client authentication. */
final readonly class BasicAuth
{
    /** OAuth client identifier. */
    public string $clientId;
    /** Client credential, possibly empty before authentication. */
    public Secret $secret;

    /** Bind the identifier and credential for encoding. */
    public function __construct(string $clientId, #[\SensitiveParameter] Secret $secret)
    {
        $this->clientId = $clientId;
        $this->secret = $secret;
    }

    /** Parse the entire field, returning null on invalid framing. */
    public static function parse(#[\SensitiveParameter] string $header): ?self
    {
        if (preg_match('/^ *Basic +([A-Za-z0-9+\/]+={0,2}) *$/iD', $header, $m) !== 1) {
            return null;
        }
        $bytes = base64_decode($m[1], true);
        if ($bytes === false || !str_contains($bytes, ':')) {
            return null;
        }
        [$id, $secret] = explode(':', mb_convert_encoding($bytes, 'UTF-8', 'ISO-8859-1'), 2);
        if ($id === '' || strpbrk($secret, "\r\n") !== false) {
            return null;
        }
        $raw = self::decode($secret);
        return $raw === Secret::PLACEHOLDER ? null : new self(self::decode($id), new Secret($raw));
    }

    private static function decode(#[\SensitiveParameter] string $part): string
    {
        $decoded = urldecode($part);
        return preg_match('/%(?![0-9a-fA-F]{2})/', $part) === 0 && mb_check_encoding($decoded, 'UTF-8') ? $decoded : $part;
    }

    /** Return a sensitive Authorization header field value. */
    public function encode(): Secret
    {
        $pair = str_replace('%2A', '*', urlencode($this->clientId) . ':' . urlencode($this->secret->expose()));
        return new Secret('Basic ' . base64_encode($pair));
    }
}

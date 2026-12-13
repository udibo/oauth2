<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

/** @internal Minimal definite-length CBOR for the local test fixture. */
final class PasskeyEncoding
{
    private static function head(int $type, int $n): string
    {
        if ($n < 0 || $n > 0xffffffff) {
            throw new \InvalidArgumentException('Unsupported CBOR size');
        }
        $tag = $type << 5;
        return match (true) {
            $n < 24 => chr($tag + $n),
            $n < 256 => pack('CC', $tag + 24, $n),
            $n < 65536 => pack('Cn', $tag + 25, $n),
            default => pack('CN', $tag + 26, $n),
        };
    }

    private static function integer(int $n): string
    {
        return $n >= 0 ? self::head(0, $n) : self::head(1, -1 - $n);
    }

    private static function text(string $s): string
    {
        return self::head(3, strlen($s)) . $s;
    }

    private static function bytes(string $s): string
    {
        return self::head(2, strlen($s)) . $s;
    }

    /** @param array<int,int|string> $key */
    public static function cose(array $key): string
    {
        $encoded = self::head(5, count($key));
        foreach ($key as $id => $value) {
            $encoded .= self::integer($id) . (is_string($value) ? self::bytes($value) : self::integer($value));
        }
        return $encoded;
    }

    private static function value(mixed $value, int $depth = 0): string
    {
        if (is_int($value)) {
            return self::integer($value);
        }
        if (is_string($value) && mb_check_encoding($value, 'UTF-8')) {
            return self::text($value);
        }
        if ($value instanceof TestPasskeyBytes) {
            return self::bytes($value->bytes);
        }
        if (!is_array($value) || $depth >= 16) {
            throw new \InvalidArgumentException('Unsupported test CBOR value');
        }
        $encoded = self::head(5, count($value));
        foreach ($value as $name => $entry) {
            $encoded .= self::value($depth === 0 ? (string) $name : $name, $depth + 1) . self::value($entry, $depth + 1);
        }
        return $encoded;
    }

    /** @param array<array-key,mixed> $statement */
    public static function attestation(string $data, string $format, array $statement): string
    {
        $encoded = self::value($statement);
        return self::head(5, 3) . self::text('fmt') . self::text($format)
            . self::text('attStmt') . $encoded . self::text('authData') . self::bytes($data);
    }

    public static function data(string $rpId, int $count, bool $verified, bool $synced, string $attested = ''): string
    {
        $flags = 1 | ($verified ? 4 : 0) | ($synced ? 24 : 0) | ($attested === '' ? 0 : 64);
        return hash('sha256', $rpId, true) . pack('CN', $flags, $count) . $attested;
    }

    public static function clientData(string $type, string $challenge, string $origin, ?string $topOrigin, ?bool $crossOrigin): string
    {
        $client = ['type' => $type, 'challenge' => $challenge, 'origin' => $origin, 'crossOrigin' => $crossOrigin ?? ($topOrigin !== null)];
        if ($topOrigin !== null) {
            $client['topOrigin'] = $topOrigin;
        }
        return json_encode($client, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }
}

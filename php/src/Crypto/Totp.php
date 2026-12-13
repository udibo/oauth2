<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Secret;

/** RFC 6238 time-based one-time password generation at an injected instant. */
final class Totp
{
    private static function normalize(#[\SensitiveParameter] string $encoded): string
    {
        return strtoupper(str_replace('=', '', \Udibo\OAuth2\Text::withoutWhitespace($encoded)));
    }
    /** Decode a padded or unpadded Base32 provisioning secret. */
    public static function decode(#[\SensitiveParameter] string $encoded): Secret
    {
        $encoded = self::normalize($encoded);
        $bits = 0;
        $buffer = 0;
        $bytes = '';
        foreach (str_split($encoded) as $char) {
            $value = strpos('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', $char);
            if ($value === false) {
                throw new \InvalidArgumentException('Invalid Base32 alphabet');
            }
            $buffer = ($buffer << 5) | $value;
            $bits += 5;
            if ($bits >= 8) {
                $bits -= 8;
                $bytes .= chr($buffer >> $bits);
                $buffer &= (1 << $bits) - 1;
            }
        }
        if ($bytes === '' || $bits >= 5 || $buffer !== 0) {
            throw new \InvalidArgumentException('Invalid Base32 final block');
        }
        return new Secret($bytes);
    }

    /** Generate a code from raw key bytes using the configured moving factor. */
    public static function code(#[\SensitiveParameter] Secret $secret, ClockInterface $clock, int $digits = 6, int $periodSeconds = 30, string $algorithm = 'SHA-1'): Secret
    {
        if ($periodSeconds < 1) {
            throw new \InvalidArgumentException('Invalid TOTP period');
        }
        return self::at($secret, intdiv($clock->now()->getTimestamp(), $periodSeconds), $digits, $algorithm);
    }

    /** Return the newest matching step. Atomically advance the stored step before accepting. */
    public static function verify(#[\SensitiveParameter] Secret $secret, #[\SensitiveParameter] Secret $code, ClockInterface $clock, ?int $lastStep = null, int $digits = 6, int $periodSeconds = 30, string $algorithm = 'SHA-1', int $windows = 1): ?int
    {
        if ($periodSeconds < 1) {
            throw new \InvalidArgumentException('Invalid TOTP period');
        }
        if ($windows < 0) {
            throw new \InvalidArgumentException('Invalid TOTP window');
        }
        $presented = \Udibo\OAuth2\Text::withoutWhitespace($code->expose());
        $current = intdiv($clock->now()->getTimestamp(), $periodSeconds);
        $match = null;
        for ($step = max(0, $current - $windows);$step <= $current + $windows;++$step) {
            if (self::at($secret, $step, $digits, $algorithm)->matches($presented) && $step > ($lastStep ?? -1)) {
                $match = $step;
            }
        }
        return $match;
    }

    private static function at(#[\SensitiveParameter] Secret $secret, int $counter, int $digits, string $algorithm): Secret
    {
        if ($digits < 1 || $counter < 0 || $secret->expose() === '') {
            throw new \InvalidArgumentException('Invalid TOTP parameters');
        }
        $hash = match ($algorithm) {
            'SHA-1' => 'sha1',
            'SHA-256' => 'sha256',
            'SHA-512' => 'sha512',
            default => throw new \InvalidArgumentException('Unsupported TOTP algorithm'),
        };
        $digest = hash_hmac($hash, pack('J', $counter), $secret->expose(), true);
        $offset = ord($digest[-1]) & 15;
        $value = ord($digest[$offset]) & 127;
        for ($i = 1; $i <= 3; ++$i) {
            $value = ($value << 8) | ord($digest[$offset + $i]);
        }
        return new Secret(substr(str_pad((string) $value, $digits, '0', STR_PAD_LEFT), -$digits));
    }
    /** Generate an unpadded Base32 seed with 160 bits of entropy. */
    public static function generate(\Random\CryptoSafeEngine $engine = new \Random\Engine\Secure()): GeneratedTotpSecret
    {
        return new GeneratedTotpSecret(new Secret((new \Random\Randomizer($engine))->getBytesFromString('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 32)));
    }
    /** Build a secret URI for scanning into an authenticator. */
    public static function provisioningUri(#[\SensitiveParameter] Secret $base32, string $issuer, string $accountName, int $digits = 6, int $periodSeconds = 30, string $algorithm = 'SHA-1'): Secret
    {
        $normalized = self::normalize($base32->expose());
        if (preg_match('/^[A-Z2-7]+$/D', $normalized) !== 1 || $digits < 1 || $periodSeconds < 1 || !in_array($algorithm, ['SHA-1','SHA-256','SHA-512'], true)) {
            throw new \InvalidArgumentException('Invalid authenticator parameters');
        }
        $encode = static fn(string $text): string => strtr(rawurlencode($text), ['%21' => '!','%27' => "'",'%28' => '(','%29' => ')','%2A' => '*']);
        $label = $encode($issuer) . ':' . $encode($accountName);
        return new Secret('otpauth://totp/' . $label . '?secret=' . $normalized . '&issuer=' . $encode($issuer) . '&algorithm=' . str_replace('-', '', $algorithm) . '&digits=' . $digits . '&period=' . $periodSeconds);
    }
}

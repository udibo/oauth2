<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Crypto\Password;

/** Bounded Django, Passlib and PHC PBKDF2 password imports. */
final readonly class Pbkdf2Verifier implements LegacyPasswordVerifierInterface
{
    /** Choose a non-secret source label for the upgrade event. */
    public function __construct(private string $id = 'pbkdf2')
    {
        if ($id === '') {
            throw new \InvalidArgumentException('Missing verifier ID');
        }
    }
    /** Source label used after migration. */
    public function id(): string
    {
        return $this->id;
    }
    /** Recognize a bounded record without hashing a password. */
    public function canVerify(#[\SensitiveParameter] Secret $stored): bool
    {
        return self::parse($stored) !== null;
    }
    /** Derive only the number of bytes present in the record. */
    public function verify(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] Secret $stored): bool
    {
        $parsed = self::parse($stored);
        if ($parsed === null || $password->expose() === '') {
            return false;
        }
        [$algorithm,$iterations,$salt,$digest] = $parsed;
        return hash_equals($digest, hash_pbkdf2($algorithm, $password->expose(), $salt, $iterations, strlen($digest), true));
    }
    /** @return array{'sha1'|'sha256'|'sha512',positive-int,string,string}|null */
    private static function parse(#[\SensitiveParameter] Secret $stored): ?array
    {
        $text = $stored->expose();
        if (strlen($text) > 8192 || !mb_check_encoding($text, 'UTF-8') || strlen(mb_convert_encoding($text, 'UTF-16LE', 'UTF-8')) > 4096) {
            return null;
        }
        if (preg_match('/^pbkdf2_(sha1|sha256|sha512)\$([^$]+)\$([^$]*)\$([^$]*)$/D', $text, $m) === 1) {
            [,$algorithm,$rounds,$salt,$encoded] = $m;
            $digest = base64_decode($encoded, true);
        } elseif (preg_match('~^\$pbkdf2(?:-(sha1|sha256|sha512))?\$([1-9][0-9]{0,9})\$([./A-Za-z0-9]+)\$([./A-Za-z0-9]+)$~D', $text, $m) === 1) {
            $algorithm = $m[1] === '' ? 'sha1' : $m[1];
            $rounds = $m[2];
            $salt = base64_decode(str_replace('.', '+', $m[3]), true);
            $digest = base64_decode(str_replace('.', '+', $m[4]), true);
        } elseif (str_starts_with($text, '$pbkdf2-')) {
            $parsed = Password::parsePhc($stored);
            if (!isset($parsed['hash_hex'],$parsed['salt_hex'])) {
                return null;
            }
            $algorithm = substr($parsed['id'], 7);
            $rounds = $parsed['params']['i'] ?? $parsed['params']['rounds'] ?? '';
            $salt = hex2bin($parsed['salt_hex']);
            $digest = hex2bin($parsed['hash_hex']);
        } else {
            return null;
        }
        if (!in_array($algorithm, ['sha1','sha256','sha512'], true)) {
            return null;
        }
        $block = match ($algorithm) {
            'sha1' => 20,'sha256' => 32,'sha512' => 64,
        };
        if ($salt === false || $digest === false || strlen($salt) > 1024 || strlen($digest) < 16 || strlen($digest) > 64) {
            return null;
        }
        $rounds = \Udibo\OAuth2\Text::trim($rounds);
        $count = match (true) {
            is_numeric($rounds) => (float) $rounds,
            preg_match('/^0x[0-9a-f]+$/iD', $rounds) === 1 => (float) hexdec(substr($rounds, 2)),
            preg_match('/^0o[0-7]+$/iD', $rounds) === 1 => (float) octdec(substr($rounds, 2)),
            preg_match('/^0b[01]+$/iD', $rounds) === 1 => (float) bindec(substr($rounds, 2)),
            default => 0.0,
        };

        if ($count < 1 || $count > 2000000 || floor($count) !== $count) {
            return null;
        }
        $iterations = (int) $count;
        $cost = $iterations * intdiv(strlen($digest) + $block - 1, $block) * ($algorithm === 'sha512' ? 2 : 1);
        if ($iterations < 1 || $cost > 2000000) {
            return null;
        }
        return [$algorithm,$iterations,$salt,$digest];
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Exact text rules for protocol input, independent of PHP's locale and request globals. */
final class Text
{
    private const string SPACE = '\x09-\x0d\x20\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}';

    /** Strip the spec's text whitespace at each end. */
    public static function trim(string $text): string
    {
        $s = self::SPACE;
        return preg_replace("/^[$s]+|[$s]+$/uD", '', $text) ?? throw new \InvalidArgumentException('Invalid text');
    }

    /** Fold a sign-in email for lookup without normalizing its characters. */
    public static function emailKey(string $text): string
    {
        return mb_strtolower(self::trim($text), 'UTF-8');
    }

    /** @return array{kind:'email'|'phone'|'username',value:string} Classification and trimmed lookup value. */
    public static function identifier(string $input): array
    {
        $value = self::trim($input);
        $kind = 'username';
        if (str_contains($value, '@')) {
            $kind = 'email';
        } elseif (preg_match('/^\+?[0-9().' . self::SPACE . '-]+$/uD', $value) === 1 && preg_match_all('/[0-9]/', $value) >= 7) {
            $kind = 'phone';
        }
        return compact('kind', 'value');
    }

    /** Parse ASCII digits in the non-negative I-JSON range. */
    public static function nonNegativeInteger(string $input): ?int
    {
        return preg_match('/^[0-9]+$/D', $input) === 1 && (int) $input <= 9007199254740991 ? (int) $input : null;
    }

    /** @return list<array{string,string}> Decoded pairs in wire order, including repeats. */
    public static function form(#[\SensitiveParameter] string $body): array
    {
        $pairs = [];
        foreach (explode('&', $body) as $part) {
            if ($part !== '') {
                [$name, $value] = explode('=', $part, 2) + [1 => ''];
                $pairs[] = [self::component($name), self::component($value)];
            }
        }
        return $pairs;
    }

    private static function component(#[\SensitiveParameter] string $part): string
    {
        // Skip valid scalar sequences. Replace a truncated valid prefix as a unit,
        // but a disallowed second byte starts its own maximal subpart.
        return self::utf8(urldecode($part));
    }
    /** @internal Decode UTF-8 with replacement for invalid bytes. */
    public static function utf8(#[\SensitiveParameter] string $bytes): string
    {
        if (mb_check_encoding($bytes, 'UTF-8')) {
            return $bytes;
        }
        $two = '[\xc2-\xdf]';
        $three = '(?:\xe0[\xa0-\xbf]|[\xe1-\xec\xee-\xef][\x80-\xbf]|\xed[\x80-\x9f])';
        $four = '(?:\xf0[\x90-\xbf]|[\xf1-\xf3][\x80-\xbf]|\xf4[\x80-\x8f])';
        $tail = '[\x80-\xbf]';
        $valid = "(?:$two|$three|$four$tail)$tail";
        return preg_replace("/$valid(*SKIP)(*F)|$four$tail?|$three|[\x80-\xff]/", "\u{fffd}", $bytes)
            ?? throw new \RuntimeException('Could not decode form bytes');
    }
    /** @internal Remove protocol whitespace from an entered code. */
    public static function withoutWhitespace(#[\SensitiveParameter] string $code): string
    {
        return preg_replace('/[' . self::SPACE . ']/u', '', $code) ?? '';
    }
}

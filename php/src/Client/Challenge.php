<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** @internal Parse challenge boundaries without treating commas inside quotes as separators. */
final class Challenge
{
    public static function contains(string $header, string $scheme, string $error): bool
    {
        $pieces = [];
        $quote = false;
        $start = 0;
        for ($i = 0,$n = strlen($header);$i < $n;++$i) {
            if ($quote && $header[$i] === '\\') {
                ++$i;
            } elseif ($header[$i] === '"') {
                $quote = !$quote;
            } elseif (!$quote && $header[$i] === ',') {
                $pieces[] = trim(substr($header, $start, $i - $start));
                $start = $i + 1;
            }
        }
        if ($quote) {
            return false;
        }
        $pieces[] = trim(substr($header, $start));
        $active = false;
        foreach ($pieces as $piece) {
            if (preg_match('/^([^\s=]+)(?:[ \t]+(?![ \t=])(.*))?$/D', $piece, $match) === 1) {
                $active = strcasecmp($scheme, $match[1]) === 0;
                $piece = $match[2] ?? '';
            }
            if ($active && preg_match('/^(?i:error)\s*=\s*("[A-Za-z0-9_]+"|[A-Za-z0-9_]+)$/D', $piece, $field) === 1 && trim($field[1], '"') === $error) {
                return true;
            }
        }
        return false;
    }
}

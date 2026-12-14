<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Classify dial addresses. Resolve names separately and check every connection address. */
final class NetworkAddress
{
    /** Normalize an IP literal, including web URL short, hex and octal IPv4 forms. */
    public static function normalize(string $host): ?string
    {
        if (str_contains($host, "\0")) {
            return null;
        }
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $host = substr($host, 1, -1);
        }
        if (str_contains($host, ':')) {
            $address = inet_pton($host);
            return $address === false ? null : (string) inet_ntop($address);
        }
        $parts = explode('.', str_ends_with($host, '.') ? substr($host, 0, -1) : $host);
        if (count($parts) > 4) {
            return null;
        }
        $number = 0;
        foreach ($parts as $index => $part) {
            if (preg_match('/^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$/D', $part) !== 1) {
                return null;
            }
            $value = intval($part, 0);
            $last = $index === count($parts) - 1;
            if ($value >= ($last ? 1 << (32 - 8 * $index) : 256)) {
                return null;
            }
            $number |= $last ? $value : $value << (24 - 8 * $index);
        }
        return long2ip($number);
    }

    /** Refuse non-public, transitional and reserved networks before dialing. */
    public static function isPublic(string $address): bool
    {
        if (str_contains($address, "\0")) {
            return false;
        }
        $bytes = inet_pton($address);
        if ($bytes === false) {
            return false;
        }
        if (strlen($bytes) === 16) {
            $hex = bin2hex($bytes);
            if (in_array(substr($hex, 0, 24), ['00000000000000000000ffff', '0064ff9b0000000000000000'], true)) {
                return self::isPublic((string) inet_ntop(substr($bytes, 12)));
            }
            return preg_match('/^[23]/', $hex) === 1 && preg_match('/^(?:20010[01]|20010db8|2002|3fff0)/', $hex) === 0;
        }
        return preg_match('/^(?:0\.|10\.|100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|127\.|169\.254\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.(?:0\.[02]|88\.99|168)\.|198\.(?:1[89]|51\.100)\.|203\.0\.113\.|22[4-9]\.|2[3-5][0-9]\.)/', $address) === 0;
    }
}

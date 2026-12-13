<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

/** @internal RFC 8017 section 9.1.2, with the JOSE hash-length salt and matching MGF1. */
final class Pss
{
    public static function verify(\OpenSSLAsymmetricKey $key, string $digest, #[\SensitiveParameter] string $input, #[\SensitiveParameter] string $signature): bool
    {
        $bits = openssl_pkey_get_details($key)['bits'] ?? 0;
        if (!is_int($bits) || $bits < 2048 || strlen($signature) !== intdiv($bits + 7, 8)
            || !openssl_public_decrypt($signature, $block, $key, OPENSSL_NO_PADDING) || !is_string($block)) {
            return false;
        }
        $emLength = intdiv($bits + 6, 8);
        $unused = 8 * $emLength - ($bits - 1);
        $mask = 255 >> $unused;
        $em = substr($block, -$emLength);
        if ((strlen($block) > $emLength && $block[0] !== "\0") || $em[-1] !== "\xbc" || ord($em[0]) > $mask) {
            return false;
        }
        $messageHash = hash($digest, $input, true);
        $length = strlen($messageHash);
        $h = substr($em, -1 - $length, $length);
        $dbLength = $emLength - $length - 1;
        $stream = '';
        for ($i = 0; strlen($stream) < $dbLength; ++$i) {
            $stream .= hash($digest, $h . pack('N', $i), true);
        }
        $db = substr($em, 0, $dbLength) ^ substr($stream, 0, $dbLength);
        $db[0] = chr(ord($db[0]) & $mask);
        $prefix = str_repeat("\0", $dbLength - $length - 1) . "\1";
        return str_starts_with($db, $prefix)
            && hash_equals($h, hash($digest, str_repeat("\0", 8) . $messageHash . substr($db, -$length), true));
    }
}

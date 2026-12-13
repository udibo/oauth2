<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** @internal UUIDv4 generation shared by opaque tokens and authorization codes. */
final class OpaqueCredential
{
    public static function generate(\Random\Randomizer $random): Secret
    {
        $bytes = $random->getBytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 15) | 64);
        $bytes[8] = chr((ord($bytes[8]) & 63) | 128);
        return new Secret(sprintf('%s%s-%s-%s-%s-%s%s%s', ...str_split(bin2hex($bytes), 4)));
    }
}

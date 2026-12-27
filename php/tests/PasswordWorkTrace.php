<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Crypto;

function hash_pbkdf2(string $algorithm, #[\SensitiveParameter] string $password, string $salt, int $iterations, int $length): string
{
    $GLOBALS['passwordWork'][] = ['pb', $iterations];
    return \hash_pbkdf2($algorithm, $password, $salt, $iterations, $length);
}

namespace Udibo\OAuth2\Identity;

function sodium_crypto_pwhash(int $length, #[\SensitiveParameter] string $password, string $salt, int $passes, int $bytes, int $algorithm): string
{
    $GLOBALS['passwordWork'][] = ['argon', $bytes / 1024, $passes, $algorithm];
    return \sodium_crypto_pwhash($length, $password, $salt, $passes, $bytes, $algorithm);
}

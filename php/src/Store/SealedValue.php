<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** @internal The encrypted column format the PDO stores share: base64(nonce . XChaCha20-Poly1305 ciphertext). */
final class SealedValue
{
    public static function seal(\Random\Randomizer $random, #[\SensitiveParameter] Secret $key, #[\SensitiveParameter] string $plain, #[\SensitiveParameter] string $associatedData): string
    {
        $nonce = $random->getBytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        return base64_encode($nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plain, $associatedData, $nonce, $key->expose()));
    }

    /** Null when the value is malformed, or was not sealed with this key and associated data. */
    public static function open(#[\SensitiveParameter] Secret $key, mixed $sealed, #[\SensitiveParameter] string $associatedData): ?string
    {
        $size = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        $bytes = is_string($sealed) ? base64_decode($sealed, true) : false;
        if ($bytes === false || strlen($bytes) < $size + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES) {
            return null;
        }
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($bytes, $size), $associatedData, substr($bytes, 0, $size), $key->expose());
        return $plain === false ? null : $plain;
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Purpose-separated AES-256-GCM sealing key for stored application data. */
final readonly class SealKey
{
    private Secret $key;

    /** Derive an independent key with a stable, distinct HKDF info label per purpose. */
    public function __construct(#[\SensitiveParameter] Secret $secret, string $info, private \Random\Randomizer $random = new \Random\Randomizer())
    {
        if ($info === '' || $secret->expose() === '') {
            throw new \InvalidArgumentException('Provide a secret and a purpose');
        }
        if (!in_array('aes-256-gcm', openssl_get_cipher_methods(), true)) {
            throw new \RuntimeException('AES-256-GCM is unavailable');
        }
        $this->key = new Secret(hash_hkdf('sha256', $secret->expose(), 32, $info));
    }

    /** Seal bytes with a fresh 96-bit nonce and a 128-bit authentication tag. */
    public function seal(#[\SensitiveParameter] string $plaintext): string
    {
        $iv = $this->random->getBytes(12);
        $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $this->key->expose(), OPENSSL_RAW_DATA, $iv, $tag);
        if ($ciphertext === false || strlen($tag) !== 16) {
            throw new \RuntimeException('Sealing failed');
        }
        return sodium_bin2base64($iv . $ciphertext . $tag, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    }

    /** Return null for tampering, truncation, bad encoding or a different key. */
    public function unseal(#[\SensitiveParameter] string $sealed): ?string
    {
        try {
            $bytes = sodium_base642bin($sealed, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        } catch (\SodiumException) {
            return null;
        }
        if (strlen($bytes) < 28) {
            return null;
        }
        $plain = openssl_decrypt(substr($bytes, 12, -16), 'aes-256-gcm', $this->key->expose(), OPENSSL_RAW_DATA, substr($bytes, 0, 12), substr($bytes, -16));
        return $plain === false ? null : $plain;
    }

    /** Authenticate and encrypt a JSON value. Secret serializes as a placeholder. Supply the explicit stored representation. */
    public function sealJson(#[\SensitiveParameter] mixed $value): string
    {
        return $this->seal(json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_LINE_TERMINATORS));
    }

    /** Decode authenticated JSON in object mode. Invalid records return null. */
    public function unsealJson(#[\SensitiveParameter] string $sealed): mixed
    {
        $value = $this->unseal($sealed);
        return $value === null ? null : json_decode($value);
    }
}

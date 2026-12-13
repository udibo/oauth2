<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Crypto\Jwk;
use Udibo\OAuth2\Secret;

/** @internal Purpose-separated keys. Only the first key seals new cookies. */
final readonly class CookieCipher
{
    /** @var non-empty-list<Secret> */
    private array $keys;
    private \Random\Randomizer $random;
    /** @param Secret|array<array-key,Secret> $keys */
    public function __construct(#[\SensitiveParameter] Secret|array $keys, string $purpose, string $context, \Random\CryptoSafeEngine $engine)
    {
        $secrets = $keys instanceof Secret ? [$keys] : $keys;
        if ($context === '' || $secrets === [] || !array_is_list($secrets)) {
            throw new \InvalidArgumentException('Supply a cookie key and application context');
        }
        $derived = [];
        foreach ($secrets as $secret) {
            if (strlen($secret->expose()) < 16) {
                throw new \InvalidArgumentException('Cookie secrets require at least 16 bytes');
            }
            $derived[] = new Secret(hash_hkdf('sha256', $secret->expose(), 32, "udibo-bff/v1/$purpose/" . $context));
        }
        $this->keys = $derived;
        $this->random = new \Random\Randomizer($engine);
    }
    public function seal(#[\SensitiveParameter] Secret $document): Secret
    {
        $nonce = $this->random->getBytes(24);
        return new Secret(Jwk::encode($nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($document->expose(), '', $nonce, $this->keys[0]->expose())));
    }
    public function open(#[\SensitiveParameter] string $cookie): ?Secret
    {
        if (strlen($cookie) > 3800 || strlen($cookie) < 54) {
            return null;
        }
        try {
            $bytes = Jwk::decode($cookie);
        } catch (\InvalidArgumentException) {
            return null;
        }
        foreach ($this->keys as $key) {
            $document = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($bytes, 24), '', substr($bytes, 0, 24), $key->expose());
            if ($document !== false) {
                return new Secret($document);
            }
        }
        return null;
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Identity\{PasswordCredential, PasswordHashParams};
use Udibo\OAuth2\Secret;

/** @internal Keep password digests out of driver diagnostics and bind each encrypted column to its account. */
final readonly class StoredIdentityCredential
{
    private \Random\Randomizer $random;

    public function __construct(#[\SensitiveParameter] private Secret $key, \Random\CryptoSafeEngine $engine, private string $driver)
    {
        if (strlen($key->expose()) !== SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES) {
            throw new \InvalidArgumentException('Expected a 32-byte identity encryption key');
        }
        $this->random = new \Random\Randomizer($engine);
    }

    public function seal(string $userKey, #[\SensitiveParameter] PasswordCredential|Secret $value): string
    {
        if ($value instanceof Secret) {
            $plain = $value->expose();
            $column = 'imported';
        } else {
            $column = 'native_data';
            $record = [
                $value->hash->expose(), $value->salt, $value->params?->algorithm, $value->params?->iterations,
            ];
            if ($value->params?->settings !== null) {
                $record[] = $value->params->settings;
            }
            $plain = json_encode($record, JSON_THROW_ON_ERROR);
        }
        $nonce = $this->random->getBytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        $cipher = base64_encode($nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
            $plain,
            "identity:v1:$column:$userKey",
            $nonce,
            $this->key->expose(),
        ));
        if ($this->driver === 'mysql' && strlen($cipher) > 65535) {
            throw new \LengthException('Credential exceeds MySQL TEXT capacity');
        }
        return $cipher;
    }

    public function open(string $userKey, string $column, mixed $value): ?Secret
    {
        if ($value === null) {
            return null;
        }
        $bytes = is_string($value) ? base64_decode($value, true) : false;
        $n = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
        if ($bytes === false || strlen($bytes) < $n + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES) {
            throw new \UnexpectedValueException('Invalid stored credential');
        }
        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            substr($bytes, $n),
            "identity:v1:$column:$userKey",
            substr($bytes, 0, $n),
            $this->key->expose(),
        );
        return $plain !== false && $plain !== '' ? new Secret($plain) : throw new \UnexpectedValueException('Credential authentication failed');
    }

    public function native(string $userKey, mixed $value): ?PasswordCredential
    {
        $plain = $this->open($userKey, 'native_data', $value);
        if ($plain === null) {
            return null;
        }
        $data = json_decode($plain->expose(), depth: 3, flags: JSON_THROW_ON_ERROR);
        if (!is_array($data) || !array_is_list($data) || (count($data) !== 4 && count($data) !== 5) || !is_string($data[0]) || !is_string($data[1])) {
            throw new \UnexpectedValueException('Invalid password record');
        }
        $params = null;
        if ($data[2] !== null || $data[3] !== null || count($data) === 5) {
            if (!is_string($data[2]) || !is_int($data[3]) || (count($data) === 5 && !is_string($data[4]))) {
                throw new \UnexpectedValueException('Invalid password parameters');
            }
            $params = new PasswordHashParams($data[2], $data[3], is_string($data[4] ?? null) ? $data[4] : null);
        }
        return new PasswordCredential(new Secret($data[0]), $data[1], $params);
    }
}

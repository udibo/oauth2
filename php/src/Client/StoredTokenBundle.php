<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Udibo\OAuth2\Secret;

/** Explicit storage boundary for a complete token set. Encrypt its document before persistence. */
final readonly class StoredTokenBundle
{
    /** Accept previously authenticated storage bytes from the application's own store. */
    public function __construct(#[\SensitiveParameter] private Secret $document) {}

    /** Preserve expiry precision, identity bindings and rotated credentials. */
    public static function fromBundle(#[\SensitiveParameter] TokenBundle $tokens): self
    {
        return new self(new Secret(json_encode([
            'access' => $tokens->accessToken->expose(),
            'type' => $tokens->tokenType,
            'expires' => $tokens->accessTokenExpiresAt?->format('x-m-d\TH:i:s.uP'),
            'scope' => $tokens->scope,
            'refresh' => $tokens->refreshToken?->expose(),
            'id' => $tokens->idToken?->expose(),
            'sub' => $tokens->subject,
            'sid' => $tokens->providerSession?->expose(),
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)));
    }

    /** Return the sensitive JSON document for encryption. */
    public function document(): Secret
    {
        return $this->document;
    }

    /** Restore credentials as Secret values. Refuse malformed or ambiguous expiry fields. */
    public function restore(): TokenBundle
    {
        $data = json_decode($this->document->expose(), flags: JSON_THROW_ON_ERROR);
        if (!$data instanceof \stdClass || !is_string($data->access ?? null) || !is_string($data->type ?? null)
            || !property_exists($data, 'expires')) {
            throw new \UnexpectedValueException('Malformed stored token set');
        }
        $time = self::text($data, 'expires');
        $expires = null;
        if ($time !== null) {
            $expires = \DateTimeImmutable::createFromFormat('x-m-d\TH:i:s.uP', $time);
            if ($expires === false || $expires->format('x-m-d\TH:i:s.uP') !== $time) {
                throw new \UnexpectedValueException('Invalid token expiry');
            }
        }
        return new TokenBundle(
            new Secret($data->access),
            $data->type,
            $expires,
            self::text($data, 'scope'),
            self::secret($data, 'refresh'),
            self::secret($data, 'id'),
            self::text($data, 'sub'),
            self::secret($data, 'sid'),
        );
    }

    private static function text(#[\SensitiveParameter] \stdClass $data, string $key): ?string
    {
        $field = $data->{$key} ?? null;
        if ($field !== null && !is_string($field)) {
            throw new \UnexpectedValueException('Invalid stored token field');
        }
        return $field;
    }

    private static function secret(#[\SensitiveParameter] \stdClass $data, string $key): ?Secret
    {
        $field = self::text($data, $key);
        return $field === null ? null : new Secret($field);
    }
}

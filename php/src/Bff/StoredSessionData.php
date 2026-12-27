<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Client\TokenBundle;
use Udibo\OAuth2\Secret;

/** Explicit sensitive JSON boundary for session storage. Encrypt before persistence. */
final readonly class StoredSessionData
{
    /** Accept authenticated storage bytes. */
    public function __construct(#[\SensitiveParameter] private Secret $document) {}
    /** Encode the session, preserving JSON object claims and microseconds. */
    public static function fromSession(#[\SensitiveParameter] SessionData $session): self
    {
        $tokens = $session->tokens;
        return new self(new Secret(json_encode([
            'created' => $session->createdAt->format('Y-m-d\TH:i:s.uP'),
            'updated' => $session->updatedAt->format('Y-m-d\TH:i:s.uP'),
            'issuer' => $session->issuer,'user' => $session->userClaims(),
            'access' => $tokens->accessToken->expose(),'type' => $tokens->tokenType,
            'expires' => $tokens->accessTokenExpiresAt?->format('Y-m-d\TH:i:s.uP'),
            'scope' => $tokens->scope,'refresh' => $tokens->refreshToken?->expose(),
            'id' => $tokens->idToken?->expose(),'sub' => $tokens->subject,'sid' => $tokens->providerSession?->expose(),
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)));
    }
    /** Return the sensitive plaintext for encryption. */
    public function document(): Secret
    {
        return $this->document;
    }
    /** Decode a previously authenticated record. */
    public function restore(): SessionData
    {
        $data = json_decode($this->document->expose(), flags: JSON_THROW_ON_ERROR);
        if (!$data instanceof \stdClass || !is_string($data->access ?? null) || !is_string($data->type ?? null) || !is_string($data->created ?? null) || !is_string($data->updated ?? null)) {
            throw new \UnexpectedValueException('Malformed BFF session');
        }
        $user = $data->user ?? null;
        if ($user !== null && !$user instanceof \stdClass) {
            throw new \UnexpectedValueException('Invalid session user');
        }
        $expires = self::text($data, 'expires');
        $tokens = new TokenBundle(new Secret($data->access), $data->type, $expires === null ? null : self::time($expires), self::text($data, 'scope'), self::secret($data, 'refresh'), self::secret($data, 'id'), self::text($data, 'sub'), self::secret($data, 'sid'));
        return new SessionData($tokens, self::time($data->created), self::time($data->updated), $user, self::text($data, 'issuer'));
    }
    private static function time(string $time): \DateTimeImmutable
    {
        $value = \DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s.uP', $time);
        if ($value === false || $value->format('Y-m-d\TH:i:s.uP') !== $time) {
            throw new \UnexpectedValueException('Invalid session time');
        }
        return $value;
    }
    private static function text(#[\SensitiveParameter] \stdClass $data, string $key): ?string
    {
        $field = $data->{$key} ?? null;
        if ($field !== null && !is_string($field)) {
            throw new \UnexpectedValueException('Invalid session field');
        }
        return $field;
    }
    private static function secret(#[\SensitiveParameter] \stdClass $data, string $key): ?Secret
    {
        $field = self::text($data, $key);
        return $field === null ? null : new Secret($field);
    }
}

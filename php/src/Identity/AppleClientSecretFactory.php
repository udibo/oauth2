<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{Secret,Text};
use Udibo\OAuth2\Crypto\{Der,Jwk};

/** Sign and renew Sign in with Apple client secrets within one worker. */
final class AppleClientSecretFactory
{
    /** Audience and issuer for Sign in with Apple. */
    public const APPLE_AUDIENCE = 'https://appleid.apple.com';
    /** Apple's maximum lifetime in seconds. */
    public const MAX_TTL_SECONDS = 15777000;
    /** Default lifetime of 180 days. */
    public const DEFAULT_TTL_SECONDS = 15552000;
    private ?Secret $cached = null;
    private int $issuedAt = 0;
    private readonly string $teamId;
    private readonly string $keyId;
    private readonly string $clientId;
    /** Supply the .p8 private key contents and Apple Developer identifiers. */
    public function __construct(string $teamId, string $keyId, string $clientId, #[\SensitiveParameter] private readonly Secret $privateKey, private readonly ClockInterface $clock, private readonly int $expiresInSeconds = self::DEFAULT_TTL_SECONDS, private readonly int $renewBeforeSeconds = 3600, private readonly string $providerId = 'apple')
    {
        $this->teamId = Text::trim($teamId);
        $this->keyId = Text::trim($keyId);
        $this->clientId = Text::trim($clientId);
        if ($this->teamId === '' || $this->keyId === '' || $this->clientId === '' || $expiresInSeconds < 1 || $expiresInSeconds > self::MAX_TTL_SECONDS || $renewBeforeSeconds < 0) {
            throw new ExternalAuthError($this->providerId, ExternalAuthErrorCode::Configuration, message: 'Check the Apple developer identifiers and client secret lifetime.');
        }
    }
    /** Return the cached JWT, renewing one hour before expiry by default. */
    public function __invoke(): Secret
    {
        $now = $this->clock->now()->getTimestamp();
        if ($this->cached === null || $now < $this->issuedAt || $now - $this->issuedAt >= $this->expiresInSeconds - $this->renewBeforeSeconds) {
            $this->cached = $this->sign($now);
            $this->issuedAt = $now;
        }
        return $this->cached;
    }
    /** Sign a fresh client-secret JWT without consulting the cache. */
    public function generate(): Secret
    {
        return $this->sign($this->clock->now()->getTimestamp());
    }
    private function sign(int $now): Secret
    {
        $pem = Text::trim($this->privateKey->expose());
        $body = Text::withoutWhitespace(str_replace(['-----BEGIN PRIVATE KEY-----','-----END PRIVATE KEY-----'], '', $pem));
        $der = base64_decode($body, true);
        if ($der === false || $der === '') {
            throw new ExternalAuthError($this->providerId, ExternalAuthErrorCode::Configuration, message: 'Expected Apple PKCS#8 private key contents.');
        }
        $key = openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n");
        $ec = $key === false ? null : (openssl_pkey_get_details($key)['ec'] ?? null);
        if ($key === false || !is_array($ec) || ($ec['curve_name'] ?? null) !== 'prime256v1') {
            throw new ExternalAuthError($this->providerId, ExternalAuthErrorCode::Configuration, message: 'Expected a P-256 private key for Sign in with Apple.');
        }
        $header = Jwk::encode(json_encode(['alg' => 'ES256','kid' => $this->keyId], JSON_THROW_ON_ERROR));
        $claims = Jwk::encode(json_encode(['iss' => $this->teamId,'iat' => $now,'exp' => $now + $this->expiresInSeconds,'aud' => self::APPLE_AUDIENCE,'sub' => $this->clientId], JSON_THROW_ON_ERROR));
        $message = $header . '.' . $claims;
        if (!openssl_sign($message, $signature, $key, OPENSSL_ALGO_SHA256) || !is_string($signature)) {
            throw new ExternalAuthError($this->providerId, ExternalAuthErrorCode::Configuration, message: 'Apple client secret signing failed.');
        }
        return new Secret($message . '.' . Jwk::encode(Der::rawSignature($signature)));
    }
}

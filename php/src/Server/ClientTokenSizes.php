<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{AccessTokenFormat,ClientInterface,SigningAlgorithm,SystemClock};

/** Preflight representative signed tokens before deploying a client or rotating keys. */
final readonly class ClientTokenSizes
{
    /** Allow room for cookie metadata in a 4 KiB cookie. */
    public const DEFAULT_MAX_ID_TOKEN_BYTES = 3900;
    /** Allow room for the authorization scheme and header name. */
    public const DEFAULT_MAX_ACCESS_TOKEN_BYTES = 7900;
    private const ID = '00000000-0000-0000-0000-000000000000';

    private function __construct(
        /** Absent when ID tokens are disabled. */
        public ?TokenSize $idToken,
        /** Absent for opaque access tokens. */
        public ?TokenSize $accessToken,
    ) {}

    /**
     * Sign representative claims with the configured keys. No tokens leave the check.
     * Defaults include a UUID subject, one hour of validity, a nonce and a proof thumbprint.
     * @throws \InvalidArgumentException If budgets are invalid or a selected key is unavailable.
     * @throws \LengthException If either signed token exceeds its budget.
     */
    public static function check(
        ClientInterface $client,
        SigningKeys $keys,
        string $issuer,
        ClockInterface $clock = new SystemClock(),
        bool $idToken = true,
        #[\SensitiveParameter]
        ?\stdClass $idTokenClaims = null,
        #[\SensitiveParameter]
        ?\stdClass $accessTokenClaims = null,
        string $subject = self::ID,
        ?string $audience = null,
        ?string $scope = null,
        int $maxIdTokenBytes = self::DEFAULT_MAX_ID_TOKEN_BYTES,
        int $maxAccessTokenBytes = self::DEFAULT_MAX_ACCESS_TOKEN_BYTES,
    ): self {
        if ($maxIdTokenBytes <= 0 || $maxAccessTokenBytes <= 0) {
            throw new \InvalidArgumentException('Token budgets must be positive');
        }
        $client = $client->registration();
        $now = $clock->now()->getTimestamp();
        $base = ['iss' => $issuer, 'iat' => $now, 'exp' => $now + 3600];
        $placeholder = str_repeat('x', 43);
        $id = $access = null;
        if ($idToken) {
            $claims = $base + ['aud' => $client->id, 'nonce' => $placeholder, 'auth_time' => $now]
                + (array) $idTokenClaims + ['sub' => $subject];
            $id = self::measure($keys, $client->idTokenSignedResponseAlg, 'JWT', (object) $claims, $maxIdTokenBytes);
        }
        if ($client->accessTokenFormat !== AccessTokenFormat::Opaque) {
            $claims = $base + ['sub' => $subject, 'client_id' => $client->id, 'aud' => $audience ?? $client->id,
                'jti' => self::ID, 'cnf' => ['jkt' => $placeholder]] + (array) $accessTokenClaims;
            if ($scope !== null && $scope !== '') {
                $claims['scope'] = $scope;
            }
            $access = self::measure($keys, $client->accessTokenSignedResponseAlg, 'at+jwt', (object) $claims, $maxAccessTokenBytes);
        }
        return new self($id, $access);
    }

    private static function measure(SigningKeys $keys, ?SigningAlgorithm $algorithm, string $type, #[\SensitiveParameter] \stdClass $claims, int $limit): TokenSize
    {
        $algorithm ??= SigningAlgorithm::from($keys->algorithms()[0]);
        $bytes = strlen($keys->sign($claims, $type, $algorithm->value)->expose());
        if ($bytes > $limit) {
            throw new \LengthException("Expected {$algorithm->value} $type size of $bytes bytes exceeds the $limit byte budget");
        }
        return new TokenSize($algorithm, $bytes);
    }
}

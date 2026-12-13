<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\{AccessTokenFormat,AccessTokenRequest,ClientInterface,ErrorCode,OAuth2Error,OpaqueTokenGenerator,RefreshTokenRequest,Secret,TokenGeneratorInterface,UserInterface};
use Udibo\OAuth2\Crypto\Jwk;

/**
 * Issue RFC 9068 access tokens and opaque refresh credentials.
 * @implements TokenGeneratorInterface<ClientInterface,UserInterface>
 */
final readonly class JwtTokenGenerator implements TokenGeneratorInterface
{
    private \Random\Randomizer $random;
    private OpaqueTokenGenerator $opaque;

    /** Client preferences override the format. A resource indicator overrides the default audience. */
    public function __construct(
        private string $issuer,
        private string $audience,
        private SigningKeys $keys,
        private ClockInterface $clock,
        private AccessTokenFormat $format = AccessTokenFormat::Jwt,
        \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure(),
        private int $maxTokenBytes = ClientTokenSizes::DEFAULT_MAX_ACCESS_TOKEN_BYTES,
    ) {
        if ($maxTokenBytes <= 0) {
            throw new \InvalidArgumentException('Expected a positive access token budget');
        }
        if ($issuer === '' || $audience === '') {
            throw new \InvalidArgumentException('Missing issuer or audience');
        }
        $this->random = new \Random\Randomizer($engine);
        $this->opaque = new OpaqueTokenGenerator($engine);
    }

    /** Generate an access credential with the requested resource and proof binding. */
    public function generateAccessToken(AccessTokenRequest $request): Secret
    {
        $client = $request->client->registration();
        if (($client->accessTokenFormat ?? $this->format) === AccessTokenFormat::Opaque) {
            return $this->opaque->generateAccessToken($request);
        }
        $claims = ['iss' => $this->issuer,'aud' => $request->resource ?? $this->audience,'client_id' => $client->id,'sub' => $request->user?->id() ?? $client->id,
            'iat' => $this->clock->now()->getTimestamp(),'exp' => $request->expiresAt?->getTimestamp() ?? throw new OAuth2Error(ErrorCode::ServerError),
            'jti' => Jwk::encode($this->random->getBytes(24)),'scope' => $request->scope === null ? null : (string) $request->scope,
            'cnf' => $request->extensions?->confirmation,'act' => self::actor($request->extensions?->actor)];
        $token = $this->keys->sign((object) array_filter($claims, static fn(mixed $v): bool => $v !== null), 'at+jwt', $client->accessTokenSignedResponseAlg?->value);
        if (strlen($token->expose()) > $this->maxTokenBytes) {
            throw new OAuth2Error(ErrorCode::ServerError);
        }
        return $token;
    }

    /** @internal Encode the delegation chain with RFC 8693 field names. */
    public static function actor(?\Udibo\OAuth2\ActorClaim $actor): ?\stdClass
    {
        if ($actor === null) {
            return null;
        }
        $out = (object) ['sub' => $actor->sub,'client_id' => $actor->clientId];
        if ($actor->act !== null) {
            $out->act = self::actor($actor->act);
        }
        return $out;
    }

    /** Mint a separate opaque refresh credential. */
    public function generateRefreshToken(RefreshTokenRequest $request): Secret
    {
        return $this->opaque->generateRefreshToken($request);
    }
}

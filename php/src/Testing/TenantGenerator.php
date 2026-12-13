<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Udibo\OAuth2\{AccessTokenRequest,ClientRegistration,OpaqueTokenGenerator,RefreshTokenRequest,Secret,TokenGeneratorInterface,User};

/**
 * @internal Issuance context belongs to a single authorization or refresh exchange.
 * @implements TokenGeneratorInterface<ClientRegistration,User>
 */
final readonly class TenantGenerator implements TokenGeneratorInterface
{
    /** @param \Closure(ClientRegistration,?User,\DateTimeImmutable,?\Udibo\OAuth2\Scope):Secret $mint */
    public function __construct(private \Closure $mint, private \Random\CryptoSafeEngine $engine) {}

    /** Generate an application-specific opaque or signed access token. */
    public function generateAccessToken(AccessTokenRequest $request): Secret
    {
        return ($this->mint)($request->client, $request->user, $request->expiresAt ?? throw new \LogicException('Missing expiry'), $request->scope);
    }

    /** Refresh credentials are opaque for every registered client. */
    public function generateRefreshToken(RefreshTokenRequest $request): Secret
    {
        return (new OpaqueTokenGenerator($this->engine))->generateRefreshToken($request);
    }
}

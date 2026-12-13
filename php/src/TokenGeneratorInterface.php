<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/**
 * Mint credentials after policy and extension decisions.
 * @template-contravariant TClient of ClientInterface
 * @template-contravariant TUser of UserInterface
 */
interface TokenGeneratorInterface
{
    /**
     * Mint a new access token, honoring any delegated actor and proof binding.
     * @param AccessTokenRequest<TClient,TUser> $request
     */
    public function generateAccessToken(AccessTokenRequest $request): Secret;

    /**
     * Mint a new refresh credential.
     * @param RefreshTokenRequest<TClient,TUser> $request
     */
    public function generateRefreshToken(RefreshTokenRequest $request): Secret;
}

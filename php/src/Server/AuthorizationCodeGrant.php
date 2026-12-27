<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Psr\Http\Message\ServerRequestInterface;
use Udibo\OAuth2\{AuthenticationContext,ClientInterface,Scope,UserInterface};
use Udibo\OAuth2\Store\AuthorizationCodeServiceInterface;

/**
 * S256 authorization code flow with application-owned sign-in and consent.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
final readonly class AuthorizationCodeGrant
{
    /**
     * Require a fresh approval decision for the current request, client and scope.
     * @param (\Closure(CodeReuseEvent<TClient>):void)|null $onCodeReuse Called after confirmed revocation.
     * @param AuthorizationCodeServiceInterface<TClient,TUser> $codes
     * @param \Closure(ServerRequestInterface,TClient):(?TUser) $user Return the authenticated user or null.
     * @param \Closure(ServerRequestInterface,TClient,TUser,?Scope):bool $approve Approve only the effective scope.
     * @param (\Closure(ServerRequestInterface,TClient,TUser):(?\Udibo\OAuth2\ActorClaim))|null $actor Verified delegation at sign-in.
     * @param (\Closure(ServerRequestInterface,TUser):(AuthenticationOutcome|AuthenticationContext))|null $authentication Sign-in event facts.
     */
    public function __construct(
        /** Single-use codes sharing the token store's transaction boundary. */
        public AuthorizationCodeServiceInterface $codes,
        /** Application sign-in resolver. */
        public \Closure $user,
        /** Application consent callback. */
        public \Closure $approve,
        /** Set false only for confidential OpenID clients that verify the nonce in the signed ID token. */
        public bool $requirePkce = true,
        /** Source of verified authentication facts. */
        public ?\Closure $authentication = null,
        /** Application-supplied actor for a delegated sign-in. */
        public ?\Closure $actor = null,
        /** Observe a replay without receiving the raw code. Observer failures do not change the refusal. */
        public ?\Closure $onCodeReuse = null,
    ) {}
}

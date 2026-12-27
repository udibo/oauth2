<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Udibo\OAuth2\{ActorClaim,ClientInterface,ErrorCode,Scope,Text,Token,UserInterface};

/**
 * RFC 8693 delegation using active local access tokens.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
final readonly class TokenExchangeGrant
{
    /**
     * Require client authentication and keep the actor by default.
     * @param (\Closure(TClient,Token<TClient,TUser>,ActorClaim,?Scope,?string,?Token<TClient,TUser>):bool)|null $mayAct
     * @param (\Closure(TClient,Token<TClient,TUser>,ActorClaim,?Scope,?string,?Token<TClient,TUser>):bool)|null $impersonate
     * @param (\Closure(TClient):bool)|null $allowPublicClient
     * @param (\Closure(TClient,?ActorClaim,?ErrorCode):void)|null $onExchange
     */
    public function __construct(
        /** Maximum number of successive actors, including the caller. */
        public int $maxActorDepth = 4,
        /** Additional authorization after mandatory scope and may_act checks. */
        public ?\Closure $mayAct = null,
        /** Explicitly permit omitting the new actor from the issued token. */
        public ?\Closure $impersonate = null,
        /** Explicitly allow an unauthenticated client registration. */
        public ?\Closure $allowPublicClient = null,
        /** Audit the requesting client, actor and optional refusal code. */
        public ?\Closure $onExchange = null,
        /** Permit a missing exp only for signed subjects with this exact nonblank verified issuer. */
        public ?string $allowMissingSubjectExpiryForIssuer = null,
    ) {
        if ($allowMissingSubjectExpiryForIssuer !== null && Text::trim($allowMissingSubjectExpiryForIssuer) === '') {
            throw new \InvalidArgumentException('Subject issuer must be nonblank');
        }
        if ($maxActorDepth < 1 || $maxActorDepth > 8) {
            throw new \InvalidArgumentException('Maximum actor depth must be between 1 and 8');
        }
    }
}

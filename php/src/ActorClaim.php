<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** One RFC 8693 actor, newest first. */
final readonly class ActorClaim
{
    /** Bind the actor to a client and any prior delegation. */
    public function __construct(
        /** Actor subject. */
        public string $sub,
        /** Client issued the actor's credential. */
        public string $clientId,
        /** Earlier actor in the chain. */
        public ?self $act = null,
    ) {
        if ($sub === '' || $clientId === '') {
            throw new \InvalidArgumentException('Missing actor identity');
        }
    }
}

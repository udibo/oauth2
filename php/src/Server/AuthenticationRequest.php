<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Udibo\OAuth2\{ClientInterface,Scope,ActorClaim};

/**
 * Verified authorization parameters on the PSR-7 request passed to sign-in and consent.
 * @template TClient of ClientInterface
 */
final readonly class AuthenticationRequest
{
    /**
     * @param TClient $client
     * @param list<string> $prompt Requested forms of interaction.
     * @param list<string> $acrValues Preferred authentication contexts, highest preference first.
     */
    public function __construct(
        /** Requested interaction modes. */
        public array $prompt,
        /** Maximum age in seconds, with zero requesting active sign-in. */
        public ?int $maxAge,
        /** Requested authentication context references. */
        public array $acrValues,
        /** Resolved application registration for this authorization request. */
        public ClientInterface $client,
        /** Original request before applying scope policy. */
        public ?Scope $requestedScope,
        /** Validated destination including an inferred sole redirect. */
        public string $redirectUri,
        /** Syntactically valid resource, subject to the policy after consent. */
        public ?string $resource = null,
        /** Verified delegation disclosed only at consent. */
        public ?ActorClaim $actor = null,
    ) {
        if ($maxAge !== null && $maxAge < 0) {
            throw new \InvalidArgumentException('Negative max_age');
        }
    }

    /** Apply prompt=login and max_age to the verified sign-in event before issuing a code. */
    public function satisfiedBy(AuthenticationOutcome $outcome, \DateTimeImmutable $now): bool
    {
        if ((in_array('login', $this->prompt, true) || $this->maxAge === 0) && !$outcome->reauthenticated) {
            return false;
        }
        if ($this->maxAge === null) {
            return true;
        }
        $when = $outcome->context?->authTime;
        if ($when === null) {
            return false;
        }
        $elapsed = $now->getTimestamp() - $when->getTimestamp();
        return $elapsed >= -60 && ($this->maxAge === 0 || $elapsed <= $this->maxAge);
    }
}

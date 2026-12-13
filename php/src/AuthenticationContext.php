<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** OIDC authentication facts retained with an authorization. */
final readonly class AuthenticationContext
{
    /** @var list<string>|null Authentication method references. */
    public ?array $amr;

    /**
     * Store the time, assurance class and methods without sharing a mutable list.
     * @param list<string>|null $amr
     */
    public function __construct(
        /** Time of the user's authentication. */
        public ?\DateTimeImmutable $authTime = null,
        /** Authentication context class reference. */
        public ?string $acr = null,
        ?array $amr = null,
    ) {
        $this->amr = $amr === null ? null : self::methods($amr);
    }

    /**
     * @param array<array-key,mixed> $input
     * @return list<string>
     */
    private static function methods(array $input): array
    {
        if (!array_is_list($input)) {
            throw new \InvalidArgumentException('Expected a list of methods');
        }
        $copy = [];
        foreach ($input as $method) {
            if (!is_string($method)) {
                throw new \InvalidArgumentException('Invalid authentication method');
            }
            $copy[] = $method;
        }
        return $copy;
    }

    /** Check an application's reauthentication window in milliseconds, allowing equal clock skew either way. */
    public function isRecentlyAuthenticated(int $maxAgeMs, \DateTimeImmutable $now): bool
    {
        $authenticated = $this->authTime === null ? 0 : Store\Database::ms($this->authTime);
        return $authenticated > 0 && abs(Store\Database::ms($now) - $authenticated) <= $maxAgeMs;
    }
}

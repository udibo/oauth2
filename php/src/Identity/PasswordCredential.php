<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Stored password derivation result. Never pass the original password here. */
final readonly class PasswordCredential
{
    /** Retain every field for a conditional credential upgrade. */
    public function __construct(
        /** Password digest, wrapped to prevent diagnostic exposure. */
        #[\SensitiveParameter]
        public Secret $hash,
        /** Encoded random salt. */
        public string $salt,
        /** Absent for historical credentials using the legacy default. */
        public ?PasswordHashParams $params = null,
    ) {
        if ($hash->expose() === '') {
            throw new \InvalidArgumentException('Empty password hash');
        }
    }

    /** Compare the stored digest, salt and parameter presence and values. */
    public function matches(#[\SensitiveParameter] self $other): bool
    {
        return $this->hash->matches($other->hash->expose())
            && hash_equals($this->salt, $other->salt)
            && $this->params?->algorithm === $other->params?->algorithm
            && $this->params?->iterations === $other->params?->iterations
            && $this->params?->settings === $other->params?->settings;
    }
}

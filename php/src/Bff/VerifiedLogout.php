<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Client\LogoutTokenSubject;
use Udibo\OAuth2\Secret;

/** Verified logout claims supplied by an application verifier. The BFF still enforces expiry and spends the token identifier. */
final readonly class VerifiedLogout
{
    /** Supply verified provider identifiers and the signed jti and exp claims. */
    public function __construct(
        /** Issuer-side session or subject. */
        public LogoutTokenSubject $subject,
        /** Signed token identifier. */
        #[\SensitiveParameter]
        public Secret $jti,
        /** Signed expiration time. */
        public \DateTimeImmutable $expiresAt,
    ) {
        if ($jti->expose() === '') {
            throw new \InvalidArgumentException('Missing logout identifier');
        }
    }
}

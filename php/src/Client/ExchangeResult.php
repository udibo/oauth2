<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Udibo\OAuth2\{Absent,Secret};

/** A verified code exchange together with the consumed request's continuation data. */
final readonly class ExchangeResult
{
    /** Keep the initiating browser's settings with the verified result. */
    public function __construct(
        /** Verified tokens, including any issued refresh credential. */
        #[\SensitiveParameter]
        public TokenBundle $tokens,
        /** Opaque caller value. Apply ReturnTo::safe before redirecting. */
        public ?string $returnTo,
        /** Requested authentication age, null when omitted, absent in legacy records. */
        public Absent|int|null $maxAge,
        /** Whether the browser forwarded a scope during login. */
        public bool $scopeForwarded,
        /** Previous session to retire after successful sign-in. */
        #[\SensitiveParameter]
        public ?Secret $replacesSession,
        /** Original token endpoint JSON, including provider extensions. */
        #[\SensitiveParameter]
        public Secret $raw,
    ) {}
}

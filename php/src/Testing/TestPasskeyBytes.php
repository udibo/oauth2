<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

/** Binary data in a test attestation statement, distinct from UTF-8 text. */
final readonly class TestPasskeyBytes
{
    /** Wrap raw bytes for the offline authenticator. */
    public function __construct(
        /** Unencoded binary field. */
        public string $bytes,
    ) {}
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Udibo\OAuth2\Identity\PasskeyAlgorithm;

/** Public snapshot of a credential belonging to a local test authenticator. */
final readonly class TestPasskeyCredential
{
    /** Describe the test registration without exposing any key material. */
    public function __construct(
        /** Base64url credential identifier. */
        public string $credentialId,
        /** Relying party that enrolled the credential. */
        public string $rpId,
        /** Base64url account identifier. */
        public string $userHandle,
        /** Last signature counter. */
        public int $signCount,
        /** Signature algorithm used by this credential. */
        public PasskeyAlgorithm $algorithm,
    ) {}
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Algorithms allowed for provider issuance, subject to backend support. */
enum SigningAlgorithm: string
{
    /** NIST P-256 and SHA-256. */
    case ES256 = 'ES256';
    /** RSA PKCS#1 v1.5 and SHA-256. */
    case RS256 = 'RS256';
    /** FIPS 204 category 2. */
    case MlDsa44 = 'ML-DSA-44';
    /** FIPS 204 category 3. */
    case MlDsa65 = 'ML-DSA-65';
    /** FIPS 204 category 5. */
    case MlDsa87 = 'ML-DSA-87';
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Signature algorithms understood by the passkey verifier. */
enum PasskeyAlgorithm: int
{
    /** Ed25519. */
    case EdDSA = -8;
    /** P-256 with SHA-256. */
    case ES256 = -7;
    /** RSA PKCS#1 v1.5 with SHA-256. */
    case RS256 = -257;
    /** ML-DSA-44 on supported OpenSSL builds. */
    case MlDsa44 = -48;
    /** ML-DSA-65 on supported OpenSSL builds. */
    case MlDsa65 = -49;
    /** ML-DSA-87 on supported OpenSSL builds. */
    case MlDsa87 = -50;
    /** Name used for key import. */
    public function algorithm(): string
    {
        return match ($this) {
            self::MlDsa44 => 'ML-DSA-44', self::MlDsa65 => 'ML-DSA-65', self::MlDsa87 => 'ML-DSA-87', default => $this->name,
        };
    }
}

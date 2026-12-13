<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Import scrypt PHC records through ext-ffi and OpenSSL's libcrypto.so.3. */
final readonly class ScryptVerifier extends NativePasswordVerifier
{
    /** Bound memory, parallelism and simultaneous checks on this verifier. */
    public function __construct(string $id = 'scrypt', int $maxMemoryBytes = 268435456, int $maxParallelism = 4, int $maxConcurrent = 4)
    {
        parent::__construct(true, $id, $maxMemoryBytes, 1, $maxParallelism, $maxConcurrent);
    }
}

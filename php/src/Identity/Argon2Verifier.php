<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Import Argon2i, Argon2id and Argon2d PHC records through ext-ffi and libargon2.so.1. */
final readonly class Argon2Verifier extends NativePasswordVerifier
{
    /** Bound memory, iterations and lanes on this verifier. */
    public function __construct(string $id = 'argon2', int $maxMemoryKiB = 262144, int $maxIterations = 10, int $maxParallelism = 16)
    {
        parent::__construct(false, $id, $maxMemoryKiB, $maxIterations, $maxParallelism);
    }
}

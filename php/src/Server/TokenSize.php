<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Udibo\OAuth2\SigningAlgorithm;

/** Size of one compact signed token, excluding any transport framing. */
final readonly class TokenSize
{
    /** Describe the selected key algorithm and the encoded length. */
    public function __construct(
        /** Signing algorithm used for this measurement. */
        public SigningAlgorithm $alg,
        /** Length in bytes of the compact serialization. */
        public int $bytes,
    ) {
        if ($bytes <= 0) {
            throw new \InvalidArgumentException('Expected a positive token size');
        }
    }
}

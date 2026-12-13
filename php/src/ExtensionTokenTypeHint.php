<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** An unrecognized token hint, treated as advisory. */
final readonly class ExtensionTokenTypeHint
{
    /** Preserve the presented spelling. */
    public function __construct(
        /** Wire spelling. */
        public string $value,
    ) {
        if (TokenTypeHint::tryFrom($value) !== null) {
            throw new \InvalidArgumentException('Known token type hint');
        }
    }
}

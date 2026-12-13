<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** An extension grant preserving its exact spelling. */
final readonly class ExtensionGrant
{
    /** Wire value of this extension. */
    public string $value;

    /** Reject registered names and malformed grant types. */
    public function __construct(string $value)
    {
        if (GrantType::tryFrom($value) !== null || preg_match('/^[\x21-\x7e]+$/D', $value) !== 1) {
            throw new \InvalidArgumentException('Expected an extension grant');
        }
        $this->value = $value;
    }
}

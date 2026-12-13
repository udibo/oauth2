<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Password validation feedback for a registration or reset form. */
final readonly class PasswordPolicyResult
{
    /** True when every check passed. */
    public bool $ok;
    /** @param list<string> $issues Validation messages in check order. */
    public function __construct(
        /** Validation messages safe for display when supplied by trusted validators. */
        public array $issues,
    ) {
        $this->ok = $issues === [];
    }
}

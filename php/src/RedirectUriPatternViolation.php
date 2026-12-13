<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Diagnostic for an application administrator registering a redirect URI. */
final readonly class RedirectUriPatternViolation
{
    /** Describe the first failed registration rule. */
    public function __construct(
        /** Stable machine-readable rule. */
        public RedirectUriPatternRule $rule,
        /** Remediation without echoing URL contents. */
        public string $message,
    ) {}
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Udibo\OAuth2\AuthenticationContext;

/** Verified result of interactive sign-in for this authorization request. */
final readonly class AuthenticationOutcome
{
    /** A restored or refreshed session does not constitute fresh sign-in. */
    public function __construct(
        /** Facts about the verified authentication event. */
        public ?AuthenticationContext $context = null,
        /** True only after the user actively authenticated for this request. */
        public bool $reauthenticated = false,
    ) {}
}

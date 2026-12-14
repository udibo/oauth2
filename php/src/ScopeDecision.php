<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** A policy can also grant a specific Scope, including an explicitly empty one. */
enum ScopeDecision
{
    /** Keep the requested scope. */
    case Accept;
    /** Refuse the request with invalid_scope. */
    case Reject;
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** How to handle throttled and locked attempts. */
enum ProtectionMode: string
{
    /** Block the attempt. */
    case Enforce = 'enforce';
    /** Report without blocking. */
    case LogOnly = 'log_only';
}

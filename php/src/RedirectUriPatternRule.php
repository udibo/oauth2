<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Rule violated by a wildcard callback registration. */
enum RedirectUriPatternRule: string
{
    /** Invalid URL or DNS labels. */
    case Syntax = 'syntax';
    /** HTTPS is mandatory for wildcard registrations. */
    case Scheme = 'scheme';
    /** Exactly one wildcard is allowed. */
    case WildcardCount = 'wildcard-count';
    /** The wildcard must occur in the leftmost host label. */
    case WildcardPlacement = 'wildcard-placement';
    /** A private parent domain must be established. */
    case ParentDomain = 'parent-domain';
}

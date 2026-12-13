<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Why the link could not sign the visitor in. */
enum SignInLinkRefusal: string
{
    /** Unknown or previously claimed link. */
    case Invalid = 'invalid';
    /** Deadline reached. */
    case Expired = 'expired';
    /** Missing browser proof or incorrect binding. */
    case OtherBrowser = 'other-browser';
}

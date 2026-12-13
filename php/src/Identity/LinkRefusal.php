<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Non-success results for account links. */
enum LinkRefusal: string
{
    /** Unknown or spent link. */
    case Invalid = 'invalid';
    /** Link passed its deadline. */
    case Expired = 'expired';
    /** The user must authenticate before continuing. */
    case SignInRequired = 'sign-in-required';
    /** Link belongs to a different account. */
    case WrongAccount = 'wrong-account';
}

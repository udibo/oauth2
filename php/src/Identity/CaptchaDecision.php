<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Whether the protected operation can continue. */
enum CaptchaDecision: string
{
    /** Continue with ordinary authentication. */
    case Pass = 'pass';
    /** Refuse the request. */
    case Fail = 'fail';
}

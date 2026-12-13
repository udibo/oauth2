<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Adapter to the challenge service chosen by the application. */
interface CaptchaProviderInterface
{
    /** Check the proof with the provider. Throw on service unavailability. */
    public function verify(#[\SensitiveParameter] Secret $token, ?CaptchaVerifyContext $context = null): CaptchaVerifyResult;
}

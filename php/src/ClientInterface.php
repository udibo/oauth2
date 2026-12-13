<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** An application client exposing its protocol registration. */
interface ClientInterface
{
    /** Return the immutable settings used to authorize requests. */
    public function registration(): ClientRegistration;
}

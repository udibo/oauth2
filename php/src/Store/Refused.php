<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\OAuth2Error;

/** The store returned an error without saving a token. The grant classifies the error. */
final readonly class Refused
{
    /** Report the store's OAuth error to the grant. */
    public function __construct(
        /** Error to classify according to spec/exchange.yaml. */
        public OAuth2Error $error,
    ) {}
}

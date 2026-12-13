<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

/** OpenID Connect authorization refusals outside the server's ErrorCode set. */
enum OidcCallbackErrorCode: string
{
    /** The provider rejected the request URI. */
    case InvalidRequestUri = 'invalid_request_uri';
    /** The provider rejected the request object. */
    case InvalidRequestObject = 'invalid_request_object';
    /** The provider does not support the registration parameter. */
    case RegistrationNotSupported = 'registration_not_supported';
}

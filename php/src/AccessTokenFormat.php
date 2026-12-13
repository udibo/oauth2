<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Client preference for the signed-token generator. */
enum AccessTokenFormat: string
{
    /** Issue an RFC 9068 token. */
    case Jwt = 'jwt';
    /** Require a token lookup. */
    case Opaque = 'opaque';
}

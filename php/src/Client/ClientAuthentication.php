<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** Authentication registered for client requests to the authorization server. */
enum ClientAuthentication: string
{
    /** Public client. */
    case None = 'none';
    /** Form-encoded client credentials in the Basic header. */
    case Basic = 'client_secret_basic';
    /** Client credentials in the POST body. */
    case Post = 'client_secret_post';
}

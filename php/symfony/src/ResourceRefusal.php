<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Symfony;

use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

/** @internal Carry only a rendered response across the firewall boundary. */
final class ResourceRefusal extends AuthenticationException
{
    public function __construct(public readonly Response $response)
    {
        parent::__construct('OAuth authentication failed');
    }
}

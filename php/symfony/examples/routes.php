<?php

declare(strict_types=1);

use Symfony\Component\Routing\RouteCollection;
use Udibo\OAuth2\Symfony\OAuth2Routes;

// Import on a dedicated issuer or BFF host.
$routes = new RouteCollection();
OAuth2Routes::mount($routes, 'oauth', '/{path}', ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'], 'app-oauth')
    ->setRequirement('path', '.*')->setDefault('path', '');
return $routes;

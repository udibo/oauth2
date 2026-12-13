<?php

declare(strict_types=1);

// Load this array under udibo_oauth2 after registering UdiboOAuth2Bundle.
return [
    'factory' => Psr\Http\Message\ServerRequestFactoryInterface::class,
    'resource_server' => 'application.api',
    'proxy' => ['prefix' => '/api', 'handler' => 'app-oauth'], // Omit when the backend has no BFF proxy.
    'handlers' => ['app-oauth' => 'application.oauth'],
];

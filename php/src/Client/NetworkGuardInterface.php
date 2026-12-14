<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\{RequestInterface,ResponseInterface};

/** PSR-18 extension for transports that enforce a per-request deadline and network policy at dial time. */
interface NetworkGuardInterface extends ClientInterface
{
    /**
     * Enforce a total deadline including DNS, connection and body transfer. Never follow redirects.
     * When private networking is disabled, check and pin each actual destination to a public address.
     */
    public function sendBounded(#[\SensitiveParameter] RequestInterface $request, int $timeoutMs, bool $allowPrivateNetwork): ResponseInterface;
}

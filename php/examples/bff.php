<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\{RequestInterface,ResponseInterface};
use Udibo\OAuth2\Bff\{Bff,EncryptedCookieAuthRequestStorage,MemorySessionStore};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/../vendor/autoload.php';

// Run a signed-out request entirely in process. In your application supply
// a PSR-18 transport with redirects disabled and the system PSR-20 clock.
$transport = new class implements ClientInterface {
    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        throw new LogicException('Signed-out requests need no issuer call.');
    }
};
$factory = new Psr17Factory();
$clock = new ManualClock(new DateTimeImmutable('@100'));
$origin = 'https://app.example';
$key = new Secret(random_bytes(32));

// Share the key and use the PDO adapters when requests cross workers.
$bff = new Bff(
    $origin,
    'https://issuer.example',
    'web',
    new ClientHttp($transport, $factory, $factory),
    $clock,
    $factory,
    $factory,
    new EncryptedCookieAuthRequestStorage($key, $origin, $clock, new MemoryAuthRequestStorage($clock)),
    new MemorySessionStore($clock),
);
$response = $bff->handle($factory->createServerRequest('GET', $origin . '/auth/session')->withHeader('x-csrf', '1'));
assert($response->getStatusCode() === 200);
assert(json_decode((string) $response->getBody())->isAuthenticated === false);

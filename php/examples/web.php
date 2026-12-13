<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Response};
use Psr\Clock\ClockInterface;
use Psr\Http\Message\{ResponseInterface,ServerRequestInterface};
use React\EventLoop\Loop;
use React\Http\{HttpServer,Middleware};
use React\Socket\SocketServer;
use Udibo\OAuth2\Client\ClientHttp;

require_once __DIR__ . '/../vendor/autoload.php';

if (PHP_SAPI !== 'cli') {
    exit;
}

$factory = new Psr17Factory();
$clock = new class implements ClockInterface {
    public function now(): DateTimeImmutable
    {
        return new DateTimeImmutable();
    }
};

// These examples use only explicitly configured endpoints. Never take an issuer from a request.
function exampleTransport(Psr17Factory $factory): ClientHttp
{
    if (!class_exists(GuzzleHttp\Client::class)) {
        throw new LogicException('Install guzzlehttp/guzzle to run the HTTP examples.');
    }
    return new ClientHttp(new GuzzleHttp\Client([
        'allow_redirects' => false, 'timeout' => 5, 'connect_timeout' => 2,
        'http_errors' => false, 'proxy' => '',
    ]), $factory, $factory);
}

function serveExample(string $host, int $port, Closure $route): void
{
    $socket = new SocketServer('127.0.0.1:' . $port);
    $server = new HttpServer(
        new Middleware\StreamingRequestMiddleware(),
        new Middleware\LimitConcurrentRequestsMiddleware(8),
        new Middleware\RequestBodyBufferMiddleware(65536),
        static function (#[SensitiveParameter] ServerRequestInterface $request) use ($host, $port, $route): ResponseInterface {
            if ($request->getHeader('Host') !== [$host . ':' . $port]) {
                return new Response(400);
            }
            try {
                return $route($request)->withHeader('Cache-Control', 'no-store')->withHeader('Referrer-Policy', 'no-referrer')
                    ->withHeader('Content-Security-Policy', "default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");
            } catch (Throwable) {
                return new Response(500, ['Cache-Control' => 'no-store'], 'Example request failed');
            }
        },
    );
    $server->listen($socket);
    echo "Development only. Listening at http://$host:$port\n";
    Loop::run();
}

function browserPage(#[SensitiveParameter] ServerRequestInterface $request, Udibo\OAuth2\Bff\Bff $backend, string $description): ResponseInterface
{
    if ($request->getMethod() === 'GET') {
        if ($request->getUri()->getPath() === '/') {
            return new Response(
                200,
                ['Content-Type' => 'text/html; charset=utf-8'],
                '<!doctype html><html lang="en"><title>Reports demo</title><h1>Reports</h1><p>' . htmlspecialchars($description) . '</p>'
                . '<p id="status" aria-live="polite">Checking session</p><a id="sign-in" href="/auth/login">Sign in</a>'
                . '<button id="sign-out" hidden>Sign out</button><script src="/session.js" defer></script></html>',
            );
        }
        if ($request->getUri()->getPath() === '/session.js') {
            return new Response(200, ['Content-Type' => 'text/javascript'], file_get_contents(__DIR__ . '/session.js'));
        }
    }
    return $backend->handle($request);
}

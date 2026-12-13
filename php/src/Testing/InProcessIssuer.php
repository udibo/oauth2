<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\{RequestInterface,ResponseInterface,ServerRequestFactoryInterface};
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Server\Endpoint;

/** A PSR-18 test transport for a single PSR-15 issuer. Never connects to a network. */
final readonly class InProcessIssuer implements ClientInterface
{
    /** @var array<string,true> */
    private array $urls;
    /**
     * Dispatch only to registered machine endpoints. Browser interactions stay explicit.
     * @param array<string,string> $endpoints Absolute URLs keyed by Endpoint value.
     */
    public function __construct(
        /** Canonical issuer URL. */
        public string $issuer,
        private RequestHandlerInterface $handler,
        private ServerRequestFactoryInterface $factory,
        array $endpoints = [],
    ) {
        ClientHttp::endpoint($issuer);
        if (str_contains($issuer, '?')) {
            throw new \InvalidArgumentException('The issuer must not contain a query');
        }
        $base = rtrim($issuer, '/');
        $prefix = (string) parse_url($base, PHP_URL_PATH);
        $urls = [];
        foreach (Endpoint::cases() as $endpoint) {
            if (in_array($endpoint, [Endpoint::Authorization,Endpoint::EndSession], true)) {
                continue;
            }
            $path = $endpoint->value;
            $url = $endpoints[$path] ?? ($endpoint === Endpoint::Metadata ? substr($base, 0, strlen($base) - strlen($prefix)) . $path . $prefix : $base . $path);
            ClientHttp::endpoint($url);
            if (str_contains($url, '?')) {
                throw new \InvalidArgumentException('Unexpected endpoint query');
            }
            $urls[(string) $factory->createServerRequest('GET', $url)->getUri()] = true;
        }
        $this->urls = $urls;
    }
    /** Dispatch the original body and individual header values without redirects. */
    public function sendRequest(#[\SensitiveParameter] RequestInterface $request): ResponseInterface
    {
        $uri = $request->getUri();
        if ($uri->getUserInfo() !== '' || $uri->getFragment() !== '' || !isset($this->urls[(string) $uri->withQuery('')])) {
            throw new class ('Request is outside the test issuer endpoints') extends \RuntimeException implements \Psr\Http\Client\ClientExceptionInterface {};
        }
        $server = $this->factory->createServerRequest($request->getMethod(), $uri)->withBody($request->getBody());
        foreach ($request->getHeaders() as $name => $values) {
            if (strtolower($name) !== 'host') {
                $server = $server->withHeader($name, $values);
            }
        }
        return $this->handler->handle($server);
    }
}

<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\TestCase;
use Psr\Http\Server\RequestHandlerInterface;
use Symfony\Component\HttpFoundation\Request;
use Udibo\OAuth2\Bridge\HttpFoundationBridge;

require_once __DIR__ . '/../conformance/FrameworkSuites.php';

final class BridgeTest extends TestCase
{
    use FrameworkSuites;

    protected function router(Harness $handler): Closure
    {
        $bridge = new HttpFoundationBridge(new Psr17Factory());
        return static fn(Request $request) => $bridge->handle($request, $handler);
    }

    public function testStreamedJsonRemainsReadable(): void
    {
        $stream = fopen('php://temp', 'rw+');
        $body = '{"0":{},"1":1}';
        fwrite($stream, $body);
        rewind($stream);
        $request = new Request(server: ['REQUEST_METHOD' => 'POST','HTTP_HOST' => 'example.test','CONTENT_TYPE' => 'application/json'], content: $stream);
        $bridge = new HttpFoundationBridge(new Psr17Factory());
        $psr = $bridge->request($request);
        self::assertSame($body, $psr->getBody()->getContents());
        self::assertSame('application/json', $psr->getHeaderLine('Content-Type'));
        self::assertSame('application/json', $request->headers->get('Content-Type'));
        self::assertNull($psr->getParsedBody());
    }

    public function testUsesRawQueryAndForm(): void
    {
        $bridge = new HttpFoundationBridge(new Psr17Factory());
        $request = new Request(['ui_tag' => 'changed'], ['ui_tag' => 'changed'], server: [
            'REQUEST_METHOD' => 'POST','REQUEST_URI' => '/authorize?ui.tag=0&ui.tag=x%2By','QUERY_STRING' => 'ui_tag=wrong',
            'HTTP_HOST' => 'example.test','CONTENT_TYPE' => 'application/x-www-form-urlencoded',
        ], content: 'scope=0&ui.tag=0&ui.tag=two');
        $psr = $bridge->request($request);
        self::assertSame('ui.tag=0&ui.tag=x%2By', $psr->getUri()->getQuery());
        self::assertSame('scope=0&ui.tag=0&ui.tag=two', (string) $psr->getBody());
        self::assertSame([], $psr->getQueryParams());
        self::assertNull($psr->getParsedBody());
        $handler = $this->createStub(RequestHandlerInterface::class);
        $handler->method('handle')->willReturn(new Response(302, ['Location' => 'https://example.test/','Set-Cookie' => ['a=0; Path=/; HttpOnly','b=2; Path=/; Secure']]));
        $response = $bridge->handle($request, $handler);
        self::assertSame(302, $response->getStatusCode());
        self::assertCount(2, $response->headers->getCookies());
        self::assertSame('0', $response->headers->getCookies()[0]->getValue());
    }

    public function testRefusesOverrideAndMalformedHeadersBeforeDispatch(): void
    {
        $bridge = new HttpFoundationBridge(new Psr17Factory());
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::never())->method('handle');
        foreach (['Content-Type' => ['application/json','text/plain'],'X-HTTP-Method-Override' => 'DELETE','X-Invalid' => "invalid\r\nfield"] as $name => $value) {
            $request = Request::create('https://example.test/token', 'POST');
            $request->headers->set($name, $value);
            self::assertSame(400, $bridge->handle($request, $handler)->getStatusCode());
        }
    }
}

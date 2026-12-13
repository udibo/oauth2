<?php

declare(strict_types=1);

use Nyholm\Psr7\{ServerRequest,Response,Uri};
use PHPUnit\Framework\TestCase;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use Udibo\OAuth2\RequestLogger;
use Udibo\OAuth2\Client\SessionState;

final class RequestLoggerTest extends TestCase
{
    public function testPsrBoundary(): void
    {
        $request = new ServerRequest('GET', 'https://user:password@rp.test/cb?code=secret&ui.tag=one&ui.tag=two#fragment');
        $handler = $this->createStub(RequestHandlerInterface::class);
        $handler->method('handle')->willReturn(new Response(204));
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('info')->with(self::matchesRegularExpression('/^--> GET \/cb\?code=\[redacted\]&ui\.tag=\[redacted\]&ui\.tag=\[redacted\] 204 [0-9]+ms$/D'));
        self::assertSame(204, (new RequestLogger($logger))->process($request, $handler)->getStatusCode());
        self::assertSame('/', RequestLogger::redactedRequestTarget(new Uri('https://example.test')));
        $uri = $this->createStub(Psr\Http\Message\UriInterface::class);
        $uri->method('getPath')->willReturn("/login\nprivate");
        self::assertSame('[redacted]', RequestLogger::redactedRequestTarget($uri));
    }

    public function testHandlerFailureSurvivesLoggerFailure(): void
    {
        $handler = $this->createStub(RequestHandlerInterface::class);
        $failure = new RuntimeException('sensitive cause');
        $handler->method('handle')->willThrowException($failure);
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('info')->with(self::matchesRegularExpression('/^--> POST \/ 500 [0-9]+ms$/D'))->willThrowException(new RuntimeException('sink'));
        $this->expectExceptionObject($failure);
        (new RequestLogger($logger))->process(new ServerRequest('POST', '/'), $handler);
    }

    public function testSnapshotSerialization(): void
    {
        self::assertSame('{"isAuthenticated":false,"user":null}', json_encode(SessionState::signedOut()->browserResponse()));
        $state = SessionState::signedIn((object) [], -1, '/logout');
        self::assertSame(0, $state->browserResponse()->sessionExpiresIn);
        self::assertSame('/logout', $state->browserResponse()->logoutUrl);
    }
}

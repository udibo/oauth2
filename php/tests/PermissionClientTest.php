<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Response};
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\{RequestInterface,StreamInterface};
use Udibo\OAuth2\{ErrorCode,OAuth2Error,Secret};
use Udibo\OAuth2\Client\{ClientHttp,PermissionClient};

final class PermissionClientTest extends TestCase
{
    private function client(Closure $send): PermissionClient
    {
        $factory = new Psr17Factory();
        $transport = $this->createStub(ClientInterface::class);
        $transport->method('sendRequest')->willReturnCallback($send);
        return new PermissionClient(new ClientHttp($transport, $factory, $factory), 'https://issuer.test/check');
    }

    public function testCheckRefusal(): void
    {
        $client = $this->client(static fn() => new Response(429, ['Retry-After' => '12'], '{"error":"rate_limited"}'));
        try {
            $client->checkPermissions(new Secret('fixture'), ['read']);
            self::fail('Expected refusal');
        } catch (OAuth2Error $error) {
            self::assertTrue($error->upstream);
            self::assertSame(500, $error->status);
            self::assertStringNotContainsString('rate_limited', json_encode($error, JSON_THROW_ON_ERROR));
            self::assertSame(429, $error->upstreamStatus);
            self::assertSame('rate_limited', $error->upstreamCode);
            self::assertSame(12, $error->retryAfterSeconds);
        }
    }

    public function testRefusalBodyDeadlineAndDuplicateDelay(): void
    {
        $factory = new Psr17Factory();
        $transport = $this->createStub(ClientInterface::class);
        $transport->method('sendRequest')->willReturn(new Response(503, ['Retry-After' => ['1','2']], '{"error":"late"}'));
        $ticks = [0,1,1000000];
        $clock = static function () use (&$ticks): int {
            return array_shift($ticks) ?? 1000000;
        };
        $client = new PermissionClient(new ClientHttp($transport, $factory, $factory, 1, true, $clock), 'https://issuer.test/check');
        try {
            $client->checkPermissions(new Secret('fixture'), ['read']);
            self::fail('Expected refusal');
        } catch (OAuth2Error $error) {
            self::assertSame(503, $error->upstreamStatus);
            self::assertNull($error->upstreamCode);
            self::assertNull($error->retryAfterSeconds);
        }
    }

    public function testReferencedListAndNumericName(): void
    {
        $name = '0';
        $client = $this->client(static function (RequestInterface $request) use (&$name) {
            self::assertSame('POST', $request->getMethod());
            self::assertSame('Bearer fixture', $request->getHeaderLine('Authorization'));
            self::assertSame('application/json', $request->getHeaderLine('Content-Type'));
            self::assertSame('{"permissions":["0"]}', (string) $request->getBody());
            $name = 'admin';
            return new Response(201, [], '{"subject":"0","results":{"0":true,"admin":true}}');
        });
        $result = $client->checkPermissions(new Secret('fixture'), [&$name]);
        $result->results()->admin = true;
        self::assertTrue($result->allowed('0'));
        self::assertFalse($result->allowed('admin'));
    }

    public function testRefusesInvalidPhpInputBeforeSending(): void
    {
        $client = $this->client(static fn() => self::fail('Unexpected send'));
        foreach ([['', 'read'],["bad\n", 'read'],['ok', ['key' => 'read']],['ok',[1]],['ok',["\0"]]] as [$token, $names]) {
            try {
                $client->checkPermissions(new Secret($token), $names);
                self::fail('Invalid input');
            } catch (InvalidArgumentException $error) {
                self::assertNotSame('', $error->getMessage());
            }
        }
    }

    public function testExample(): void
    {
        require_once __DIR__ . '/../examples/permissions.php';
        $factory = new Psr17Factory();
        $transport = $this->createStub(ClientInterface::class);
        $transport->method('sendRequest')->willReturnCallback(static function (RequestInterface $request) {
            $input = json_decode((string) $request->getBody());
            self::assertSame('projects:edit', $input->permissions);
            return new Response(200, [], json_encode(['subject' => 'sam','resource' => $input->resource,'results' => ['projects:edit' => true]]));
        });
        self::assertTrue(canEditProject(new ClientHttp($transport, $factory, $factory), 'https://issuer.test/api/check', new Secret('fixture'), '0'));
    }

    public function testPsrTransportFailures(): void
    {
        $stream = $this->createMock(StreamInterface::class);
        $stream->expects(self::exactly(2))->method('close')->willThrowException(new RuntimeException());
        $stream->expects(self::never())->method('read');
        $stalled = $this->createStub(StreamInterface::class);
        $stalled->method('read')->willReturn('');
        $stalled->method('eof')->willReturn(false);
        $temporary = ErrorCode::TemporarilyUnavailable;
        foreach ([
            [static fn() => new Response(403, [], $stream),ErrorCode::ServerError],
            [static fn() => new Response(200, [], $stalled),$temporary],
            [static fn() => new Response(503, [], $stream),$temporary],
            [static fn() => new Response(200, [], str_repeat('a', 65537)),ErrorCode::ServerError],
            [static fn() => throw new RuntimeException('private context'),$temporary],
        ] as [$send,$expected]) {
            try {
                $this->client($send)->checkPermissions(new Secret('fixture'), 'read');
                self::fail('Expected refusal');
            } catch (OAuth2Error $error) {
                self::assertSame($expected, $error->error);
                self::assertTrue($error->upstream);
                self::assertNull($error->getPrevious());
            }
        }
    }
}

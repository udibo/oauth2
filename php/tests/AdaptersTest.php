<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\{ClientEndpoint, ErrorCode, OAuth2Error, SealKey, Secret};

final class AdaptersTest extends TestCase
{
    public function testPsr15ThrowableBoundary(): void
    {
        $factory = new Psr17Factory();
        $request = $factory->createServerRequest('POST', '/token')->withHeader('Authorization', 'Basic invalid');
        $handler = new class implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                throw new OAuth2Error(ErrorCode::InvalidClient, headers: ['Set-Cookie' => 'unsafe']);
            }
        };
        $response = (new ClientEndpoint($handler, $factory, $factory))->handle($request);
        self::assertSame(401, $response->getStatusCode());
        self::assertFalse($response->hasHeader('Set-Cookie'));
        self::assertTrue($response->hasHeader('WWW-Authenticate'));
    }

    public function testSealVectors(): void
    {
        $suite = json_decode(file_get_contents('../conformance/vectors/seal.json'), flags: JSON_THROW_ON_ERROR);
        $key = new SealKey(new Secret($suite->secret), $suite->info);
        foreach ($suite->open as $row) {
            self::assertSame($row->plaintext, $key->unseal($row->sealed));
            if ($row->plaintext !== null) {
                self::assertSame($row->plaintext, $key->unseal($key->seal($row->plaintext)));
            }
        }
        $this->expectException(InvalidArgumentException::class);
        new SealKey(new Secret(''), $suite->info);
    }
}

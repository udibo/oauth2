<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\{ClientEndpoint, ErrorCode, OAuth2Error, SealKey, Secret};

require_once __DIR__ . '/VectorRows.php';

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

    public function testPrivateFailureReporting(): void
    {
        $factory = new Psr17Factory();
        $handler = new class implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                throw new OAuth2Error(ErrorCode::InvalidRequest, "invalid \xff");
            }
        };
        $logger = $this->createMock(\Psr\Log\LoggerInterface::class);
        $logger->expects(self::once())->method('error')->with('OAuth client endpoint failed', ['cause' => InvalidArgumentException::class]);
        $endpoint = new ClientEndpoint($handler, $factory, $factory, logger: $logger);
        self::assertSame(500, $endpoint->handle($factory->createServerRequest('POST', '/token'))->getStatusCode());
        $this->expectException(InvalidArgumentException::class);
        new ClientEndpoint($handler, $factory, $factory, "bad\r\n");
    }

    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    public function testUnavailableCipher(): void
    {
        require __DIR__ . "/unavailable-ciphers.php";
        $this->expectException(RuntimeException::class);
        new SealKey(new Secret("test"), "purpose");
    }

    public static function sealVectorsRows(): iterable
    {
        foreach (VectorRows::load('seal', 'open') as $id => [$row, $group, $suite]) {
            yield $id => [$row, $group, $suite];
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('sealVectorsRows')]
    public function testSealVectors(stdClass $row, string $group, stdClass $suite): void
    {
        $key = new SealKey(new Secret($suite->secret), $suite->info);

        self::assertSame($row->plaintext, $key->unseal($row->sealed));
        if ($row->plaintext !== null) {
            self::assertSame($row->plaintext, $key->unseal($key->seal($row->plaintext)));
        }
    }

    public function testEmptySealSecret(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new SealKey(new Secret(''), VectorRows::read('seal')->info);
    }
}

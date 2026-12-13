<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{Pkce,ReturnTo,SealKey,Secret};
use Udibo\OAuth2\Client\DpopProof;

final class NavigationTest extends TestCase
{
    public function testBrowserPathConversion(): void
    {
        $process = proc_open(['node', 'scripts/navigation-interop.ts'], [['pipe', 'r'], ['pipe', 'w'], STDERR], $pipes, __DIR__ . '/..');
        self::assertIsResource($process);
        fclose($pipes[0]);
        $lines = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        self::assertSame(0, proc_close($process));
        self::assertNotSame('', $lines);
        foreach (explode("\n", trim($lines)) as $line) {
            $row = json_decode($line, flags: JSON_THROW_ON_ERROR);
            self::assertSame($row->accepted, ReturnTo::safe($row->value));
            self::assertSame($row->next, ReturnTo::loginContinuation($row->value, $row->authorizeEndpoint ?? null));
        }
        $this->expectException(InvalidArgumentException::class);
        ReturnTo::loginContinuation('/', 'https://localhost:invalid');
    }

    public function testNativeTypes(): void
    {
        $key = DpopProof::generateKey();
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        self::assertInstanceOf(DpopProof::class, new DpopProof($key));
        $state = Pkce::generateState();
        self::assertSame(36, strlen($state->expose()));
        $cipher = new SealKey(new Secret(random_bytes(32)), 'fixture');
        $data = (object) ['0' => new stdClass(), '1' => ['0']];
        self::assertEquals($data, $cipher->unsealJson($cipher->sealJson($data)));
        self::assertNull($cipher->unsealJson(''));
        $this->expectException(JsonException::class);
        $cipher->sealJson(NAN);
    }

    public function testExplicitMethodMap(): void
    {
        $method = static fn(Secret $value): string => Pkce::challenge($value);
        self::assertSame($method, Pkce::method(null, ['S256' => $method]));
        self::assertNull(Pkce::method('plain'));
        self::assertNull(Pkce::method('S256', ['S256' => 'strlen']));
    }
}

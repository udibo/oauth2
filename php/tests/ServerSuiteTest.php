<?php

declare(strict_types=1);

use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../conformance/Harness.php';

final class ServerSuiteTest extends TestCase
{
    public function testServerScenarios(): void
    {
        $harness = new Harness(server: new ServerHarness(new PDO('sqlite::memory:')));
        $worker = proc_open(['node', 'scripts/server.ts'], [['pipe', 'r'], ['pipe', 'w'], STDERR], $pipes, __DIR__ . '/..');
        self::assertIsResource($worker);
        try {
            while (($line = fgets($pipes[1])) !== false) {
                [$method, $path, $headers,$body] = json_decode($line, flags: JSON_THROW_ON_ERROR);
                $request = new ServerRequest($method, $path, (array) $headers, $body);
                $response = $harness->handle($request);
                $answer = json_encode([$response->getStatusCode(), $response->getHeaders(),(string) $response->getBody()], JSON_THROW_ON_ERROR) . "\n";
                self::assertSame(strlen($answer), fwrite($pipes[0], $answer));
            }
        } finally {
            fclose($pipes[0]);
            fclose($pipes[1]);
            $status = proc_close($worker);
        }
        self::assertSame(0, $status);
    }
}

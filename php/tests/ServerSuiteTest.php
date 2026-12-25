<?php

declare(strict_types=1);

use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../conformance/Harness.php';
require_once __DIR__ . '/Support.php';

final class ServerSuiteTest extends TestCase
{
    public function testServerScenarios(): void
    {
        $harness = new Harness(server: new ServerHarness(new PDO('sqlite::memory:')));
        runConformanceWorker('scripts/server.ts', static function (array $line) use ($harness): array {
            [$method, $path, $headers, $body] = $line;
            $response = $harness->handle(new ServerRequest($method, $path, $headers, $body));
            return [$response->getStatusCode(), $response->getHeaders(), (string) $response->getBody()];
        });
    }
}

<?php

declare(strict_types=1);

use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../conformance/Harness.php';
require_once __DIR__ . '/Support.php';

final class IdentitySuiteTest extends TestCase
{
    public function testIdentityScenarios(): void
    {
        $harness = new Harness();
        runConformanceWorker('scripts/identity.ts', static function (array $line) use ($harness): array {
            [$method, $path, $body] = $line;
            $response = $harness->handle(new ServerRequest($method, $path, [], $body));
            return [$response->getStatusCode(), (string) $response->getBody()];
        });
    }
}

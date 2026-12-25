<?php

declare(strict_types=1);

use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../conformance/Harness.php';
require_once __DIR__ . '/Support.php';

final class BffSuiteTest extends TestCase
{
    public function testBffScenarios(): void
    {
        $harness = new Harness(browser: new BffHarness(null));
        runConformanceWorker('scripts/bff.ts', static function (array $line) use ($harness): array {
            [$method, $path, $headers, $body] = $line;
            $response = $harness->handle(new ServerRequest($method, $path, $headers, base64_decode($body, true)));
            return [$response->getStatusCode(), $response->getHeaders(), base64_encode((string) $response->getBody())];
        });
    }
}

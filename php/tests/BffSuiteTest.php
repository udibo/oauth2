<?php

declare(strict_types=1);

use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../conformance/Harness.php';

final class BffSuiteTest extends TestCase
{
    public function testBffScenarios(): void
    {
        $harness = new Harness(browser: new BffHarness(null));
        $worker = proc_open(['node', 'scripts/bff.ts'], [['pipe', 'r'], ['pipe', 'w'], STDERR], $pipes, __DIR__ . '/..');
        self::assertIsResource($worker);
        try {
            while (($line = fgets($pipes[1])) !== false) {
                [$method, $path,$headers, $body] = json_decode($line, flags: JSON_THROW_ON_ERROR);
                $response = $harness->handle(new ServerRequest($method, $path, (array) $headers, base64_decode($body, true)));
                $answer = json_encode([$response->getStatusCode(), $response->getHeaders(),base64_encode((string) $response->getBody())], JSON_THROW_ON_ERROR) . "\n";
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

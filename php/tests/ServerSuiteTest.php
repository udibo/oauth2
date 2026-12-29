<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../conformance/Harness.php';
require_once __DIR__ . '/Support.php';

final class ServerSuiteTest extends TestCase
{
    public function testServerScenarios(): void
    {
        runConformanceWorker('scripts/server.ts', new Harness(server: new ServerHarness(new PDO('sqlite::memory:'))));
    }
}

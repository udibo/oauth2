<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../conformance/Harness.php';
require_once __DIR__ . '/Support.php';

final class ClientSuiteTest extends TestCase
{
    public function testClientScenarios(): void
    {
        runConformanceWorker('scripts/client.ts', new Harness());
    }
}

<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../conformance/Harness.php';
require_once __DIR__ . '/Support.php';

final class BffSuiteTest extends TestCase
{
    public function testBffScenarios(): void
    {
        runConformanceWorker('scripts/bff.ts', new Harness(browser: new BffHarness(null)));
    }
}

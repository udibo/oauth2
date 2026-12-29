<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../conformance/Harness.php';
require_once __DIR__ . '/Support.php';

final class IdentitySuiteTest extends TestCase
{
    public function testIdentityScenarios(): void
    {
        $harness = new Harness();
        $log = tempnam(sys_get_temp_dir(), 'identity-harness-');
        $previous = ini_set('error_log', $log);
        try {
            runConformanceWorker('scripts/identity.ts', $harness, ['CONFORMANCE_HARNESS_LOG' => $log]);
        } catch (Throwable $failure) {
            fwrite(STDERR, (string) file_get_contents($log));
            throw $failure;
        } finally {
            ini_set('error_log', (string) $previous);
            unlink($log);
        }
    }
}

<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * @internal Report the conditional branches of the memory fixture in JUnit.
 * CI requires every corresponding positive test, including durable PDO races.
 * @phpstan-require-extends TestCase
 */
trait MemoryContractConditions
{
    /** [contract:token-store/revokecode/revokecode-ignores-presenting-client-any] */
    public function testUnboundClient(): void
    {
        self::markTestSkipped("PHP stores check the presenting client before revoking a replayed code's tokens.");
    }

    /** [contract:token-store/revokecode/revokecode-ignores-presented-verifier-replay] */
    public function testUnboundVerifier(): void
    {
        self::markTestSkipped("PHP stores bind a replayed code to the verifier that redeemed it.");
    }

    /** [contract:code-exchange/revokecode-ignores-presented-verifier-replay] */
    public function testUnboundExchange(): void
    {
        self::markTestSkipped("PHP stores bind a replayed code to the verifier that redeemed it.");
    }

    /** [contract:code-exchange/independent-handles-not-covered] */
    public function testMemoryCodeHandles(): void
    {
        self::markTestSkipped("The memory fixture has one handle. PDO runs the same cases with independent connections.");
    }

    /** [contract:device-code-exchange/independent-handles-not-covered] */
    public function testMemoryDeviceHandles(): void
    {
        self::markTestSkipped("The memory fixture has one handle. PDO runs the same cases with independent connections.");
    }

    /** [contract:token-rotation/independent-handles-not-covered] */
    public function testMemoryRotationHandles(): void
    {
        self::markTestSkipped("The memory fixture has one handle. PDO runs the same cases with independent connections.");
    }

    /** [contract:auth-request-storage/take-not-implemented-two-callbacks] */
    public function testNonAtomicCallback(): void
    {
        self::markTestSkipped("PHP's auth request stores take atomically.");
    }

    /** [contract:auth-request-storage/independent-handles-not-covered] */
    public function testMemoryCallbackHandles(): void
    {
        self::markTestSkipped("The memory fixture has one handle. PDO runs the same cases with independent connections.");
    }
}

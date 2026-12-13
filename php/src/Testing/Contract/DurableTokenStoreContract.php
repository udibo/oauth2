<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientInterface, UserInterface};

/**
 * Durable variant of the token suite. Return a fresh independent connection
 * on each tokens() call. Workers must open separate handles before the race.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait DurableTokenStoreContract
{
    /** @use TokenStoreContract<TClient,TUser> */
    use TokenStoreContract;

    /** [contract:token-rotation/independent-handles/rotates-token-after-writer-closes] */
    public function testRotationAfterClose(): void
    {
        $this->startFamily();
        $parent = $this->tokens()->getRefreshToken('r-a');
        self::assertNotNull($parent);
        self::assertNotNull($this->tokens()->rotate($parent, $this->pairFixture('b')));
        $this->assertGone('a');
        $this->assertLive('b');
    }

    /** [contract:token-rotation/independent-handles/one-successor-n-handles] */
    public function testIndependentRotation(): void
    {
        $this->testConcurrentRotation();
    }

    /** Arrange for the next successor insert to throw inside the transaction. */
    abstract protected function rejectSuccessorInsert(): void;

    /** [contract:token-rotation/rolls-claim-back-insert-fails] */
    public function testFailedInsertReleasesClaim(): void
    {
        $parent = $this->startFamily();
        $next = $this->pairFixture('b');
        $this->rejectSuccessorInsert();
        $store = $this->tokens();
        try {
            $store->rotate($parent, $next);
        } catch (\RuntimeException) {
            $this->assertLive('a');
            $this->assertGone('b');
            self::assertNull($this->tokens()->getRevokedRefreshToken('r-a'));
            self::assertNull($this->tokens()->getRevokedRefreshToken('r-b'));
            return;
        }
        self::fail('Expected the insert to fail');
    }
}

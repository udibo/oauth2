<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\MfaStoreInterface;

/**
 * Enrollment, replay and recovery guarantees shared by MFA adapters.
 * @phpstan-require-extends TestCase
 */
trait MfaStoreContract
{
    /** Return an isolated store for this test, shared by all its workers. */
    abstract protected function mfaStore(): MfaStoreInterface;

    /**
     * Start one worker per argument on a barrier for the user "alice".
     * Activate [seed, step], advance an integer step or consume a digest string.
     * @param 'activate'|'advance'|'consume' $action
     * @param list<array{string,int}|int|string> $arguments
     * @return list<bool> Outcomes in argument order.
     */
    abstract protected function raceMfa(string $action, array $arguments): array;

    private function enrolledMfa(): MfaStoreInterface
    {
        $store = $this->mfaStore();
        $store->setPendingTotp('alice', new Secret('AAAA'));
        self::assertTrue($store->activateTotp('alice', new Secret('AAAA'), 10));
        return $store;
    }

    /** @return list<string> */
    private function mfaHashes(): array
    {
        return $this->mfaStore()->getRecoveryHashes('alice');
    }

    /** [contract:mfa-store/gettotp-setpendingtotp/returns-undefined-user-no-record] */
    public function testMfaAbsent(): void
    {
        $s = $this->mfaStore();
        self::assertNull($s->getTotp('alice'));
    }

    /** [contract:mfa-store/gettotp-setpendingtotp/stores-pending-secret-without-activating] */
    public function testMfaPending(): void
    {
        $s = $this->mfaStore();
        $s->setPendingTotp('alice', new Secret('AAAA'));
        self::assertSame('AAAA', $s->getTotp('alice')?->pendingSecretBase32?->expose());
        $r = $s->getTotp('alice');
        self::assertNull($r->secretBase32);
        self::assertNull($r->lastStep);
    }

    /** [contract:mfa-store/gettotp-setpendingtotp/replaces-previous-pending-secret] */
    public function testMfaReplacement(): void
    {
        $s = $this->mfaStore();
        $s->setPendingTotp('alice', new Secret('AAAA'));
        $s->setPendingTotp('alice', new Secret('BBBB'));
        self::assertSame('BBBB', $s->getTotp('alice')?->pendingSecretBase32?->expose());
    }

    /** [contract:mfa-store/gettotp-setpendingtotp/keeps-active-credential-new-enrollment] */
    public function testMfaPreserve(): void
    {
        $s = $this->enrolledMfa();
        $s->setPendingTotp('alice', new Secret('BBBB'));
        self::assertSame('AAAA', $s->getTotp('alice')?->secretBase32?->expose());
        self::assertSame('BBBB', $s->getTotp('alice')->pendingSecretBase32?->expose());
        self::assertSame(10, $s->getTotp('alice')->lastStep);
    }

    /** [contract:mfa-store/gettotp-setpendingtotp/keeps-each-users-record-separate] */
    public function testMfaIsolation(): void
    {
        $s = $this->mfaStore();
        $s->setPendingTotp('alice', new Secret('AAAA'));
        $s->setPendingTotp('bob', new Secret('BBBB'));
        self::assertSame('AAAA', $s->getTotp('alice')?->pendingSecretBase32?->expose());
        self::assertSame('BBBB', $s->getTotp('bob')?->pendingSecretBase32?->expose());
    }

    /** [contract:mfa-store/activatetotp/promotes-matching-pending-secret-clears] */
    public function testMfaPromote(): void
    {
        $s = $this->enrolledMfa();
        self::assertSame('AAAA', $s->getTotp('alice')?->secretBase32?->expose());
        self::assertSame(10, $s->getTotp('alice')->lastStep);
        self::assertNull($s->getTotp('alice')->pendingSecretBase32);
    }

    /** [contract:mfa-store/activatetotp/refuses-user-has-no-pending] */
    public function testMfaNoPending(): void
    {
        $s = $this->mfaStore();
        self::assertFalse($s->activateTotp('alice', new Secret('AAAA'), 10));
        self::assertNull($s->getTotp('alice'));
        $s = $this->enrolledMfa();
        self::assertFalse($s->activateTotp('alice', new Secret('AAAA'), 10));
        self::assertSame('AAAA', $s->getTotp('alice')?->secretBase32?->expose());
        self::assertSame(10, $s->getTotp('alice')->lastStep);
    }

    /** [contract:mfa-store/activatetotp/refuses-secret-newer-enrollment-replaced] */
    public function testMfaStale(): void
    {
        $s = $this->mfaStore();
        $s->setPendingTotp('alice', new Secret('AAAA'));
        $s->setPendingTotp('alice', new Secret('BBBB'));
        self::assertFalse($s->activateTotp('alice', new Secret('AAAA'), 10));
        self::assertSame('BBBB', $s->getTotp('alice')?->pendingSecretBase32?->expose());
        self::assertNull($s->getTotp('alice')->secretBase32);
    }

    /** [contract:mfa-store/activatetotp/activates-exactly-n-concurrent-confirmations] */
    public function testMfaConcurrentConfirmation(): void
    {
        $s = $this->mfaStore();
        $s->setPendingTotp('alice', new Secret('AAAA'));
        self::assertCount(1, array_filter($this->raceMfa('activate', array_fill(0, 8, ['AAAA', 10]))));
        self::assertSame('AAAA', $s->getTotp('alice')?->secretBase32?->expose());
        self::assertNull($s->getTotp('alice')->pendingSecretBase32);
        self::assertSame(10, $s->getTotp('alice')->lastStep);
    }

    /** [contract:mfa-store/activatetotp/activates-exactly-two-concurrent-enrollments] */
    public function testMfaConcurrentReplacement(): void
    {
        $s = $this->mfaStore();
        $s->setPendingTotp('alice', new Secret('AAAA'));
        $s->setPendingTotp('alice', new Secret('BBBB'));
        self::assertSame([false,true], $this->raceMfa('activate', [['AAAA',10],['BBBB',20]]));
        self::assertSame('BBBB', $s->getTotp('alice')?->secretBase32?->expose());
        self::assertSame(20, $s->getTotp('alice')->lastStep);
        self::assertNull($s->getTotp('alice')->pendingSecretBase32);
    }

    /** [contract:mfa-store/cleartotp/removes-active-credential-any-pending] */
    public function testMfaClear(): void
    {
        $s = $this->enrolledMfa();
        $s->setPendingTotp('alice', new Secret('BBBB'));
        $s->clearTotp('alice');
        self::assertNull($s->getTotp('alice'));
    }

    /** [contract:mfa-store/cleartotp/no-op-user-no-record] */
    public function testMfaClearAbsent(): void
    {
        $s = $this->mfaStore();
        $s->clearTotp('alice');
        self::assertNull($s->getTotp('alice'));
    }

    /** [contract:mfa-store/advancelaststep/advances-higher-step] */
    public function testMfaAdvance(): void
    {
        $s = $this->enrolledMfa();
        self::assertTrue($s->advanceLastStep('alice', 11));
        self::assertSame(11, $s->getTotp('alice')?->lastStep);
    }

    /** [contract:mfa-store/advancelaststep/refuses-step-already-spent] */
    public function testMfaSpent(): void
    {
        $s = $this->enrolledMfa();
        self::assertFalse($s->advanceLastStep('alice', 10));
        self::assertSame(10, $s->getTotp('alice')?->lastStep);
    }

    /** [contract:mfa-store/advancelaststep/refuses-earlier-step-leaving-guard] */
    public function testMfaRegress(): void
    {
        $s = $this->enrolledMfa();
        self::assertFalse($s->advanceLastStep('alice', 9));
        self::assertSame(10, $s->getTotp('alice')?->lastStep);
    }

    /** [contract:mfa-store/advancelaststep/refuses-user-no-record] */
    public function testMfaMissingAdvance(): void
    {
        $s = $this->mfaStore();
        self::assertFalse($s->advanceLastStep('alice', 11));
        self::assertNull($s->getTotp('alice'));
    }

    /** [contract:mfa-store/advancelaststep/admits-exactly-n-concurrent-claims] */
    public function testMfaSameStep(): void
    {
        $s = $this->enrolledMfa();
        self::assertCount(1, array_filter($this->raceMfa('advance', array_fill(0, 8, 11))));
        self::assertSame(11, $s->getTotp('alice')?->lastStep);
    }

    /** [contract:mfa-store/advancelaststep/never-regresses-under-concurrent-claims] */
    public function testMfaDifferentSteps(): void
    {
        $s = $this->enrolledMfa();
        $results = $this->raceMfa('advance', range(11, 18));
        self::assertTrue($results[7]);
        self::assertSame(18, $s->getTotp('alice')?->lastStep);
        self::assertFalse($s->advanceLastStep('alice', 17));
    }

    /** [contract:mfa-store/recovery-hashes-user/reads-none-redeems-none] */
    public function testMfaNoCredential(): void
    {
        $s = $this->mfaStore();
        self::assertSame([], $this->mfaHashes());
        self::assertFalse($s->consumeRecoveryHash('alice', 'one'));
    }

    /** [contract:mfa-store/recovery-hashes/returns-empty-list-user-none] */
    public function testMfaEmpty(): void
    {
        self::assertSame([], $this->mfaHashes());
    }

    /** [contract:mfa-store/recovery-hashes/replaces-stored-set-exactly] */
    public function testMfaReplace(): void
    {
        $s = $this->mfaStore();
        $s->setRecoveryHashes('alice', ['one','two']);
        $s->setRecoveryHashes('alice', ['three']);
        self::assertSame(['three'], $this->mfaHashes());
        self::assertFalse($s->consumeRecoveryHash('alice', 'one'));
    }

    /** [contract:mfa-store/recovery-hashes/clears-set-given-empty-list] */
    public function testMfaRemoveAll(): void
    {
        $s = $this->mfaStore();
        $s->setRecoveryHashes('alice', ['one','two']);
        $s->setRecoveryHashes('alice', []);
        self::assertSame([], $this->mfaHashes());
        self::assertFalse($s->consumeRecoveryHash('alice', 'one'));
    }

    /** [contract:mfa-store/recovery-hashes/keeps-each-users-codes-separate] */
    public function testMfaRecoveryIsolation(): void
    {
        $s = $this->mfaStore();
        $s->setRecoveryHashes('alice', ['one','two']);
        $s->setRecoveryHashes('bob', ['other']);
        self::assertSame(['one','two'], $this->mfaHashes());
        self::assertFalse($s->consumeRecoveryHash('bob', 'one'));
        self::assertTrue($s->consumeRecoveryHash('bob', 'other'));
    }

    /** [contract:mfa-store/recovery-hashes/burns-consumed-hash-refuses-afterwards] */
    public function testMfaBurn(): void
    {
        $s = $this->mfaStore();
        $s->setRecoveryHashes('alice', ['one','two']);
        self::assertTrue($s->consumeRecoveryHash('alice', 'one'));
        self::assertFalse($s->consumeRecoveryHash('alice', 'one'));
        self::assertSame(['two'], $this->mfaHashes());
    }

    /** [contract:mfa-store/recovery-hashes/refuses-hash-was-never-stored] */
    public function testMfaUnknown(): void
    {
        $s = $this->mfaStore();
        $s->setRecoveryHashes('alice', ['one','two']);
        self::assertFalse($s->consumeRecoveryHash('alice', 'three'));
        self::assertSame(['one','two'], $this->mfaHashes());
    }

    /** [contract:mfa-store/recovery-hashes/burns-code-exactly-n-concurrent] */
    public function testMfaConcurrentBurn(): void
    {
        $s = $this->mfaStore();
        $s->setRecoveryHashes('alice', ['one','two']);
        self::assertCount(1, array_filter($this->raceMfa('consume', array_fill(0, 8, 'one'))));
        self::assertSame(['two'], $this->mfaHashes());
        self::assertFalse($s->consumeRecoveryHash('alice', 'one'));
    }

    /** [contract:mfa-store/recovery-hashes/burns-both-codes-two-different] */
    public function testMfaSeparateBurns(): void
    {
        $s = $this->mfaStore();
        $s->setRecoveryHashes('alice', ['one','two']);
        self::assertSame([true,true], $this->raceMfa('consume', ['one','two']));
        self::assertSame([], $this->mfaHashes());
    }
}

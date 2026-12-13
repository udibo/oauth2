<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Store\{TokenFlowRecord, TokenFlowStoreInterface};

/**
 * Reusable atomic link store checks for identity adapters.
 * @phpstan-require-extends TestCase
 */
trait TokenFlowStoreContract
{
    /** Return a fresh handle sharing the current test's records. */
    abstract protected function tokenFlows(): TokenFlowStoreInterface;

    /**
     * Release one worker per digest at a common barrier. Stamp @125 plus
     * the worker index, or replace with a password-reset record for user-1.
     * @param 'claim'|'replace' $operation
     * @param list<string> $hashes
     * @return list<bool> Claim results or true for completed replacements.
     */
    abstract protected function raceTokenFlows(string $operation, array $hashes): array;

    private function linkFixture(string $hash, string $purpose = 'password-reset', string $subject = 'user-1', int $expiry = 180): TokenFlowRecord
    {
        return new TokenFlowRecord(
            $hash,
            $purpose,
            $subject,
            new \DateTimeImmutable("@$expiry"),
            new \DateTimeImmutable('@120'),
            (object) ['email' => 'user@example.com','binding' => 'a-sign-in-link-binding','nested' => (object) ['list' => [1,'two']]],
        );
    }

    private function assertLink(#[\SensitiveParameter] TokenFlowRecord $saved): void
    {
        $found = $this->tokenFlows()->get($saved->tokenHash);
        self::assertNotNull($found);
        self::assertSame($saved->tokenHash, $found->tokenHash);
        self::assertSame($saved->purpose, $found->purpose);
        self::assertSame($saved->subject, $found->subject);
        self::assertEquals($saved->expiresAt, $found->expiresAt);
        self::assertEquals($saved->createdAt, $found->createdAt);
        self::assertEquals($saved->consumedAt, $found->consumedAt);
        self::assertEquals($saved->data(), $found->data());
    }

    /** [contract:token-flow-store/save-get/returns-null-unknown-token-hash] */
    public function testTokenFlowMissing(): void
    {
        self::assertNull($this->tokenFlows()->get('unknown'));
    }

    /** [contract:token-flow-store/save-get/round-trips-every-field-saved] */
    public function testTokenFlowSave(): void
    {
        $row = $this->linkFixture('one');
        $this->tokenFlows()->save($row);
        $this->assertLink($row);
    }

    /** [contract:token-flow-store/save-get/returns-expired-record-rather-than] */
    public function testTokenFlowExpired(): void
    {
        $row = $this->linkFixture('expired', expiry: 121);
        $this->tokenFlows()->save($row);
        $this->assertLink($row);
    }

    /** [contract:token-flow-store/save-get/keeps-records-different-hashes-independent] */
    public function testTokenFlowSeparate(): void
    {
        $a = $this->linkFixture('one');
        $b = $this->linkFixture('two', expiry: 240);
        $this->tokenFlows()->save($a);
        $this->tokenFlows()->save($b);
        $this->assertLink($a);
        $this->assertLink($b);
    }

    /** [contract:token-flow-store/markconsumed/claims-live-record-stamps] */
    public function testTokenFlowStamp(): void
    {
        $this->tokenFlows()->save($this->linkFixture('one'));
        $time = new \DateTimeImmutable('@125');
        self::assertTrue($this->tokenFlows()->markConsumed('one', $time));
        self::assertEquals($time, $this->tokenFlows()->get('one')?->consumedAt);
    }

    /** [contract:token-flow-store/markconsumed/refuses-record-already-consumed-keeping] */
    public function testTokenFlowReplay(): void
    {
        $this->tokenFlows()->save($this->linkFixture('one'));
        $time = new \DateTimeImmutable('@125');
        self::assertTrue($this->tokenFlows()->markConsumed('one', $time));
        self::assertFalse($this->tokenFlows()->markConsumed('one', new \DateTimeImmutable('@126')));
        self::assertEquals($time, $this->tokenFlows()->get('one')?->consumedAt);
    }

    /** [contract:token-flow-store/markconsumed/refuses-unknown-token-hash] */
    public function testTokenFlowMissingClaim(): void
    {
        self::assertFalse($this->tokenFlows()->markConsumed('missing', new \DateTimeImmutable('@125')));
    }

    /** [contract:token-flow-store/markconsumed/claims-token-exactly-n-concurrent] */
    public function testTokenFlowClaimRace(): void
    {
        $this->tokenFlows()->save($this->linkFixture('one'));
        $wins = array_keys($this->raceTokenFlows('claim', array_fill(0, 8, 'one')), true, true);
        self::assertCount(1, $wins);
        self::assertSame(125 + $wins[0], $this->tokenFlows()->get('one')?->consumedAt?->getTimestamp());
    }

    /** [contract:token-flow-store/markconsumed/claims-both-tokens-two-different] */
    public function testTokenFlowDistinctClaims(): void
    {
        $this->tokenFlows()->save($this->linkFixture('one'));
        $this->tokenFlows()->save($this->linkFixture('two'));
        self::assertSame([true,true], $this->raceTokenFlows('claim', ['one','two']));
        self::assertNotNull($this->tokenFlows()->get('one')?->consumedAt);
        self::assertNotNull($this->tokenFlows()->get('two')?->consumedAt);
    }

    /** [contract:token-flow-store/replacepending/replaces-pairs-pending-records-new] */
    public function testTokenFlowReplacement(): void
    {
        $this->tokenFlows()->save($this->linkFixture('old'));
        $this->tokenFlows()->replacePending($this->linkFixture('new'));
        self::assertNull($this->tokenFlows()->get('old'));
        self::assertNotNull($this->tokenFlows()->get('new'));
    }

    /** [contract:token-flow-store/replacepending/round-trips-every-field-new] */
    public function testTokenFlowReplacementFields(): void
    {
        $this->tokenFlows()->save($this->linkFixture('old'));
        $row = $this->linkFixture('new', expiry: 240);
        $this->tokenFlows()->replacePending($row);
        $this->assertLink($row);
    }

    private function checkLinkIsolation(bool $replace): void
    {
        $store = $this->tokenFlows();
        $store->save($this->linkFixture('mine'));
        $other = $this->linkFixture('other', subject: 'user-2');
        $email = $this->linkFixture('email', 'email-verification');
        $store->save($other);
        $store->save($email);
        $store->save($this->linkFixture('used'));
        $time = new \DateTimeImmutable('@125');
        self::assertTrue($store->markConsumed('used', $time));
        if ($replace) {
            $store->replacePending($this->linkFixture('new'));
        } else {
            $store->deleteBySubject('password-reset', 'user-1');
        }
        self::assertNull($store->get('mine'));
        self::assertEquals($time, $store->get('used')?->consumedAt);
        $this->assertLink($other);
        $this->assertLink($email);
    }

    /** [contract:token-flow-store/replacepending/keeps-consumed-records-other-subjects] */
    public function testTokenFlowReplacementIsolation(): void
    {
        $this->checkLinkIsolation(true);
    }

    /** [contract:token-flow-store/replacepending/leaves-exactly-n-concurrent-replacements] */
    public function testTokenFlowReplacementRace(): void
    {
        $ids = array_map(static fn(int $i): string => "racer-$i", range(0, 7));
        self::assertSame(array_fill(0, 8, true), $this->raceTokenFlows('replace', $ids));
        $pending = [];
        foreach ($ids as $id) {
            $row = $this->tokenFlows()->get($id);
            if ($row !== null && $row->consumedAt === null) {
                $pending[] = $id;
            }
        }
        self::assertCount(1, $pending);
    }

    /** [contract:token-flow-store/deletebysubject/drops-pending-tokens] */
    public function testTokenFlowDelete(): void
    {
        $this->tokenFlows()->save($this->linkFixture('one'));
        $this->tokenFlows()->save($this->linkFixture('two'));
        $this->tokenFlows()->deleteBySubject('password-reset', 'user-1');
        self::assertNull($this->tokenFlows()->get('one'));
        self::assertNull($this->tokenFlows()->get('two'));
    }

    /** [contract:token-flow-store/deletebysubject/leaves-other-subjects-other-purposes] */
    public function testTokenFlowDeleteIsolation(): void
    {
        $this->checkLinkIsolation(false);
    }

    /** [contract:token-flow-store/deletebysubject/no-op-pair-has-no] */
    public function testTokenFlowDeleteMissing(): void
    {
        $this->tokenFlows()->save($this->linkFixture('untouched'));
        $this->tokenFlows()->deleteBySubject('password-reset', 'user-2');
        self::assertNotNull($this->tokenFlows()->get('untouched'));
    }

    /** [contract:token-flow-store/deletebysubject/keeps-already-consumed-record-so] */
    public function testTokenFlowRetainConsumed(): void
    {
        $this->tokenFlows()->save($this->linkFixture('used'));
        $this->tokenFlows()->save($this->linkFixture('pending'));
        $time = new \DateTimeImmutable('@125');
        self::assertTrue($this->tokenFlows()->markConsumed('used', $time));
        $this->tokenFlows()->deleteBySubject('password-reset', 'user-1');
        self::assertNull($this->tokenFlows()->get('pending'));
        self::assertEquals($time, $this->tokenFlows()->get('used')?->consumedAt);
    }
}

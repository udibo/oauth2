<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Identity\{IdentityUserInterface, PasswordCredential, PasswordHashParams};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\IdentityUserStoreInterface;

/**
 * Credential upgrade, migration, reset and verification guarantees.
 * @template TIdentity of IdentityUserInterface
 * @phpstan-require-extends TestCase
 */
trait IdentityUserStoreContract
{
    /** @return IdentityUserStoreInterface<TIdentity> An isolated store shared by all handles in this case. */
    abstract protected function identityUsers(): IdentityUserStoreInterface;

    /** @return array{profile:array<string,mixed>,identifier:string,email:string} Fresh account inputs. */
    abstract protected function identityProfile(int $sequence): array;

    /** Provide an account without a native credential, optionally with an imported hash. */
    abstract protected function importedIdentity(int $sequence, #[\SensitiveParameter] ?Secret $hash): IdentityUserInterface;

    /** Change the mailbox and reset verification. */
    abstract protected function setIdentityEmail(string $id, string $email): void;

    /** Read the current mailbox verification flag. */
    abstract protected function isIdentityVerified(string $id): bool;

    /** Add an independently revocable session for this account. */
    abstract protected function startIdentitySession(string $id): string;

    /** Read authoritative session status by account and public record ID. */
    abstract protected function identitySessionLive(string $userId, string $id): bool;

    /**
     * Arrange one failure in the indicated part of the next reset.
     * @param 'credential'|'legacy'|'sessions' $step
     */
    abstract protected function failIdentityReset(string $step): void;

    /**
     * Release eight workers together. Each calls replaceCredential with the same expected
     * credential and the corresponding candidate. Return outcomes in candidate order.
     * @param list<PasswordCredential> $candidates
     * @return list<bool>
     */
    abstract protected function raceIdentityUpgrade(string $userId, #[\SensitiveParameter] ?PasswordCredential $expected, #[\SensitiveParameter] array $candidates): array;

    private function originalPassword(): PasswordCredential
    {
        return new PasswordCredential(new Secret(str_repeat('11', 32)), str_repeat('22', 16), new PasswordHashParams('pbkdf2-sha256', 600000));
    }

    private function updatedPassword(string $byte = '33'): PasswordCredential
    {
        return new PasswordCredential(new Secret(str_repeat($byte, 32)), str_repeat('44', 16), new PasswordHashParams('pbkdf2-sha256', 700000));
    }

    /** @return TIdentity */
    private function newIdentity(int $sequence = 1): IdentityUserInterface
    {
        return $this->identityUsers()->create($this->identityProfile($sequence)['profile'], $this->originalPassword());
    }

    private function assertPasswordRecord(string $id, #[\SensitiveParameter] PasswordCredential $expected): void
    {
        $value = $this->identityUsers()->getCredential($id);
        self::assertNotNull($value);
        self::assertTrue($value->hash->matches($expected->hash->expose()));
        self::assertSame($expected->salt, $value->salt);
        self::assertSame($expected->params?->algorithm, $value->params?->algorithm);
        self::assertSame($expected->params?->iterations, $value->params?->iterations);
    }

    /** [contract:identity-user-store/returns-undefined-unknown-lookup-keys] */
    public function testIdentityUserUnknown(): void
    {
        $store = $this->identityUsers();
        self::assertNull($store->findByIdentifier('missing-identity-contract@example.invalid'));
        self::assertNull($store->findByEmail('missing-identity-contract@example.invalid'));
        self::assertNull($store->getCredential('00000000-0000-4000-8000-000000000000'));
    }

    /** [contract:identity-user-store/creates-distinct-users-resolves-each] */
    public function testIdentityUserLookup(): void
    {
        $first = $this->newIdentity();
        $second = $this->newIdentity(2);
        self::assertNotSame($first->id(), $second->id());
        $store = $this->identityUsers();
        foreach ([1 => $first,2 => $second] as $index => $user) {
            $profile = $this->identityProfile($index);
            self::assertNotSame('', $user->id());
            self::assertSame($user->id(), $store->findByIdentifier($profile['identifier'])?->id());
            self::assertSame($user->id(), $store->findByEmail($profile['email'])?->id());
            self::assertSame($profile['email'], $store->emailOf($user));
            $this->assertPasswordRecord($user->id(), $this->originalPassword());
        }
    }

    /** [contract:identity-user-store/replaces-every-credential-field-without] */
    public function testIdentityUserWrite(): void
    {
        $id = $this->newIdentity()->id();
        $other = $this->newIdentity(2)->id();
        $this->identityUsers()->setCredential($id, $this->updatedPassword());
        $this->assertPasswordRecord($id, $this->updatedPassword());
        $this->assertPasswordRecord($other, $this->originalPassword());
    }

    /** [contract:identity-user-store/compares-credential-values-including-every] */
    public function testIdentityUserCompare(): void
    {
        $id = $this->newIdentity()->id();
        $store = $this->identityUsers();
        $old = $this->originalPassword();
        $new = $this->updatedPassword();
        $legacy = new PasswordCredential($old->hash, $old->salt);
        foreach ([
            new PasswordCredential($new->hash, $old->salt, $old->params),
            new PasswordCredential($old->hash, $new->salt, $old->params),
            new PasswordCredential($old->hash, $old->salt, new PasswordHashParams('other', 600000)),
            new PasswordCredential($old->hash, $old->salt, new PasswordHashParams('pbkdf2-sha256', 600001)),
            $legacy,
        ] as $wrong) {
            self::assertFalse($store->replaceCredential($id, $wrong, $new));
            $this->assertPasswordRecord($id, $old);
        }
        self::assertTrue($store->replaceCredential($id, $this->originalPassword(), $new));
        self::assertFalse($store->replaceCredential($id, $old, $old));
        $this->assertPasswordRecord($id, $new);
        $store->setCredential($id, $legacy);
        self::assertTrue($store->replaceCredential($id, new PasswordCredential($old->hash, $old->salt), $new));
        $this->assertPasswordRecord($id, $new);
    }

    /** [contract:identity-user-store/upgrades-absent-credential-only-once] */
    public function testIdentityUserFirstUpgrade(): void
    {
        $id = $this->importedIdentity(1, null)->id();
        self::assertNull($this->identityUsers()->getCredential($id));
        $wins = $this->raceIdentityUpgrade($id, null, array_fill(0, 8, $this->updatedPassword()));
        self::assertCount(8, $wins);
        self::assertCount(1, array_filter($wins));
        $this->assertPasswordRecord($id, $this->updatedPassword());
    }

    /** [contract:identity-user-store/allows-exactly-concurrent-replacement-same] */
    public function testIdentityUserUpgradeRace(): void
    {
        $id = $this->newIdentity()->id();
        $other = $this->newIdentity(2)->id();
        $candidates = [];
        for ($i = 5;$i < 13;++$i) {
            $candidates[] = $this->updatedPassword(sprintf('%02x', $i));
        }
        $wins = $this->raceIdentityUpgrade($id, $this->originalPassword(), $candidates);
        self::assertCount(8, $wins);
        $indices = array_keys($wins, true, true);
        self::assertCount(1, $indices);
        $this->assertPasswordRecord($id, $candidates[$indices[0]]);
        $this->assertPasswordRecord($other, $this->originalPassword());
    }

    /** @return array{string,string,string} */
    private function resetIdentityFixture(int $sequence): array
    {
        $id = $this->importedIdentity($sequence, new Secret('imported-hash-one'))->id();
        $this->identityUsers()->setCredential($id, $this->originalPassword());
        return [$id,$this->startIdentitySession($id),$this->startIdentitySession($id)];
    }

    /** [contract:identity-user-store/resets-credential-revokes-every-session] */
    public function testIdentityUserReset(): void
    {
        [$id,$first,$second] = $this->resetIdentityFixture(1);
        $other = $this->newIdentity(2)->id();
        $third = $this->startIdentitySession($other);
        self::assertSame(2, $this->identityUsers()->resetCredential($id, $this->updatedPassword()));
        $this->assertPasswordRecord($id, $this->updatedPassword());
        self::assertFalse($this->identitySessionLive($id, $first));
        self::assertFalse($this->identitySessionLive($id, $second));
        self::assertNull($this->identityUsers()->getLegacyCredential($id));
        $this->assertPasswordRecord($other, $this->originalPassword());
        self::assertTrue($this->identitySessionLive($other, $third));
        self::assertSame(0, $this->identityUsers()->resetCredential($id, $this->updatedPassword()));
    }

    /** [contract:identity-user-store/changes-nothing-reset-fails-step] */
    public function testIdentityUserResetRollback(): void
    {
        foreach (['credential','legacy','sessions'] as $index => $step) {
            [$id,$first,$second] = $this->resetIdentityFixture($index + 1);
            $this->failIdentityReset($step);
            $failed = false;
            try {
                $this->identityUsers()->resetCredential($id, $this->updatedPassword());
            } catch (\Exception) {
                $failed = true;
            }
            self::assertTrue($failed, $step);
            $this->assertPasswordRecord($id, $this->originalPassword());
            self::assertTrue($this->identitySessionLive($id, $first));
            self::assertTrue($this->identitySessionLive($id, $second));
            self::assertTrue($this->identityUsers()->getLegacyCredential($id)?->matches('imported-hash-one') === true);
        }
    }

    /** [contract:identity-user-store/verifies-only-issued-email-idempotent] */
    public function testIdentityUserEmail(): void
    {
        $user = $this->newIdentity();
        $other = $this->newIdentity(2);
        $id = $user->id();
        $store = $this->identityUsers();
        self::assertFalse($this->isIdentityVerified($id));
        $changed = 'changed-identity-contract@example.invalid';
        $this->setIdentityEmail($id, $changed);
        $store->markEmailVerified($id, $this->identityProfile(1)['email']);
        self::assertFalse($this->isIdentityVerified($id));
        $store->markEmailVerified($id, $changed);
        $store->markEmailVerified($id, $changed);
        self::assertTrue($this->isIdentityVerified($id));
        self::assertFalse($this->isIdentityVerified($other->id()));
    }

    /** [contract:identity-user-store/upgrades-imported-credential-only-imported] */
    public function testIdentityUserBoundUpgrade(): void
    {
        $hash = new Secret('imported-hash-one');
        $id = $this->importedIdentity(1, $hash)->id();
        $store = $this->identityUsers();
        self::assertFalse($store->replaceCredential($id, null, $this->updatedPassword(), new Secret('imported-hash-two')));
        $store->clearLegacyCredential($id);
        self::assertFalse($store->replaceCredential($id, null, $this->updatedPassword(), $hash));
        self::assertNull($store->getCredential($id));
        $bound = $this->importedIdentity(2, $hash)->id();
        self::assertTrue($store->replaceCredential($bound, null, $this->updatedPassword(), new Secret('imported-hash-one')));
        $this->assertPasswordRecord($bound, $this->updatedPassword());
    }

    /** [contract:identity-user-store/clears-selected-imported-credential-idempotent] */
    public function testIdentityUserClearLegacy(): void
    {
        $first = $this->importedIdentity(1, new Secret('imported-hash-one'))->id();
        $second = $this->importedIdentity(2, new Secret('imported-hash-two'))->id();
        $store = $this->identityUsers();
        self::assertTrue($store->getLegacyCredential($first)?->matches('imported-hash-one') === true);
        $store->clearLegacyCredential($first);
        $store->clearLegacyCredential($first);
        self::assertNull($store->getLegacyCredential($first));
        self::assertTrue($store->getLegacyCredential($second)?->matches('imported-hash-two') === true);
    }
}

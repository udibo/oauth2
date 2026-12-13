<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{AuthRequestRecord, Secret};
use Udibo\OAuth2\Store\AuthRequestStorageInterface;

/**
 * Atomic authorization request storage for a private session. Start each case empty.
 * @phpstan-require-extends TestCase
 */
trait AuthRequestStorageContract
{
    /** Handle to this test's private storage. */
    abstract protected function requests(): AuthRequestStorageInterface;

    /** Time at which a fresh sign-in begins. */
    abstract protected function requestNow(): \DateTimeImmutable;

    /**
     * Release all claimants together. Return their results in input order.
     * @param list<string> $states
     * @return list<AuthRequestRecord|null>
     */
    abstract protected function raceRequests(#[\SensitiveParameter] array $states): array;

    private function pending(string $name = 'one', ?int $age = 300): AuthRequestRecord
    {
        return new AuthRequestRecord(new Secret("verifier-$name"), $this->requestNow(), '/dashboard', 'openid profile', $age, $age !== null, new Secret("session-$name"));
    }

    private function sameRequest(#[\SensitiveParameter] AuthRequestRecord $expected, #[\SensitiveParameter] ?AuthRequestRecord $actual): void
    {
        self::assertNotNull($actual);
        self::assertTrue($expected->codeVerifier->matches($actual->codeVerifier->expose()));
        self::assertTrue($expected->replacesSession?->matches($actual->replacesSession?->expose() ?? ''));
        self::assertEquals($expected->createdAt, $actual->createdAt);
        self::assertSame($expected->returnTo, $actual->returnTo);
        self::assertSame($expected->scope, $actual->scope);
        self::assertSame($expected->maxAge, $actual->maxAge);
        self::assertSame($expected->scopeForwarded, $actual->scopeForwarded);
    }

    /** [contract:auth-request-storage/set-get-delete/returns-null-unknown-state] */
    public function testMissingRequest(): void
    {
        self::assertNull($this->requests()->get('unknown'));
    }

    /** [contract:auth-request-storage/set-get-delete/round-trips-every-field-stored] */
    public function testStoredRequest(): void
    {
        $record = $this->pending();
        $this->requests()->set('a', $record);
        $this->sameRequest($record, $this->requests()->get('a'));
    }

    /** [contract:auth-request-storage/set-get-delete/returns-recorded-maxage-null-null] */
    public function testRecordedNull(): void
    {
        $record = $this->pending(age: null);
        $this->requests()->set('a', $record);
        $this->sameRequest($record, $this->requests()->get('a'));
    }

    /** [contract:auth-request-storage/set-get-delete/keeps-records-under-different-states] */
    public function testSeparateRequests(): void
    {
        $a = $this->pending();
        $b = $this->pending('two');
        $this->requests()->set('a', $a);
        $this->requests()->set('b', $b);
        $this->sameRequest($a, $this->requests()->get('a'));
        $this->sameRequest($b, $this->requests()->get('b'));
    }

    /** [contract:auth-request-storage/set-get-delete/deletes-record-leaves-others] */
    public function testDeleteRequest(): void
    {
        $this->requests()->set('a', $this->pending());
        $this->requests()->set('b', $b = $this->pending('two'));
        $this->requests()->delete('a');
        self::assertNull($this->requests()->get('a'));
        $this->sameRequest($b, $this->requests()->get('b'));
    }

    /** [contract:auth-request-storage/set-get-delete/clears-every-record] */
    public function testClearRequests(): void
    {
        $this->requests()->set('a', $this->pending());
        $this->requests()->set('b', $this->pending('two'));
        $this->requests()->clear();
        self::assertNull($this->requests()->get('a'));
        self::assertNull($this->requests()->get('b'));
    }

    /** [contract:auth-request-storage/take/implemented] */
    public function testRequestClaimAvailable(): void
    {
        $this->requests()->set('probe', $this->pending());
        self::assertNotNull($this->requests()->take('probe'));
    }

    /** [contract:auth-request-storage/take/returns-record-removes] */
    public function testClaimRequest(): void
    {
        $this->requests()->set('a', $a = $this->pending());
        $this->sameRequest($a, $this->requests()->take('a'));
        self::assertNull($this->requests()->get('a'));
        self::assertNull($this->requests()->take('a'));
    }

    /** [contract:auth-request-storage/take/returns-null-unknown-state] */
    public function testClaimMissingRequest(): void
    {
        self::assertNull($this->requests()->take('unknown'));
    }

    /** [contract:auth-request-storage/take/hands-record-exactly-n-concurrent] */
    public function testConcurrentRequestClaims(): void
    {
        $this->requests()->set('a', $a = $this->pending());
        $results = $this->raceRequests(array_fill(0, 8, 'a'));
        self::assertCount(8, $results);
        $winners = array_values(array_filter($results, static fn(?AuthRequestRecord $v): bool => $v !== null));
        self::assertCount(1, $winners);
        $this->sameRequest($a, $winners[0]);
        self::assertNull($this->requests()->get('a'));
    }

    /** [contract:auth-request-storage/take/hands-each-record-own-taker] */
    public function testConcurrentDifferentRequests(): void
    {
        $this->requests()->set('a', $a = $this->pending());
        $this->requests()->set('b', $b = $this->pending('two'));
        [$first, $second] = $this->raceRequests(['a', 'b']);
        $this->sameRequest($a, $first);
        $this->sameRequest($b, $second);
    }
}

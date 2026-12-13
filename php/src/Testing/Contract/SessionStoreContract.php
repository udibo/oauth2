<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Bff\{BoundedSessionStoreInterface,RefreshLeaseInterface,RefreshLockStoreInterface,SessionData};
use Udibo\OAuth2\Client\TokenBundle;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

/**
 * Run against a fresh bounded store with a 60 second lifetime. Return independent handles for durable storage.
 * @phpstan-require-extends TestCase
 */
trait SessionStoreContract
{
    /** Return a handle to the current test session namespace. */
    abstract protected function browserSessions(): BoundedSessionStoreInterface&RefreshLockStoreInterface;
    /** Return the clock shared by session handles. */
    abstract protected function browserClock(): ManualClock;
    /**
     * Start two concurrent refreshes. Each reads the current numeric access token and increments it through the lease.
     * When requested the first holder throws before writing. Return the observed values in ascending order.
     * @return list<int>
     */
    abstract protected function competeForSession(#[\SensitiveParameter] string $cookie, bool $throw): array;
    private function browserData(string $value = '0'): SessionData
    {
        $now = $this->browserClock()->now();
        return new SessionData(new TokenBundle(new Secret($value), 'Bearer', $now->modify('+30 seconds'), '0', new Secret('refresh' . $value), new Secret('id'), 'op', new Secret('sid')), $now, $now, (object) ['sub' => 'local'], 'https://issuer.test');
    }
    /** [contract:session-store/create-returns-non-empty-cookie] */
    public function testBrowserCookie(): void
    {
        self::assertNotSame('', $this->browserSessions()->create($this->browserData())->expose());
    }
    /** [contract:session-store/read-returns-null-unknown-cookie] */
    public function testBrowserUnknown(): void
    {
        self::assertNull($this->browserSessions()->read('unknown'));
    }
    /** [contract:session-store/create-read-round-trips-session] */
    public function testBrowserRoundTrip(): void
    {
        $data = $this->browserData();
        $saved = $this->browserSessions()->read($this->browserSessions()->create($data)->expose());
        self::assertNotNull($saved);
        self::assertTrue($saved->tokens->accessToken->matches('0'));
        self::assertTrue($saved->tokens->refreshToken?->matches('refresh0'));
        self::assertTrue($saved->tokens->idToken?->matches('id'));
        self::assertTrue($saved->tokens->providerSession?->matches('sid'));
        self::assertSame('op', $saved->tokens->subject);
        self::assertSame('0', $saved->tokens->scope);
        self::assertEquals($data->tokens->accessTokenExpiresAt, $saved->tokens->accessTokenExpiresAt);
        self::assertEquals($data->updatedAt, $saved->updatedAt);
        self::assertEquals($data->user, $saved->user);
        self::assertSame($data->issuer, $saved->issuer);
    }
    /** [contract:session-store/preserves-createdat-which-carries-sessions] */
    public function testBrowserStart(): void
    {
        $data = $this->browserData();
        $id = $this->browserSessions()->create($data)->expose();
        $this->browserClock()->advance(20);
        self::assertEquals($data->createdAt, $this->browserSessions()->read($id)?->createdAt);
    }
    /** [contract:session-store/update-reflects-changes-subsequent-read] */
    public function testBrowserUpdate(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        $next = $this->browserSessions()->update($id, $this->browserData('1'));
        self::assertTrue($this->browserSessions()->read($next->expose())?->tokens->accessToken->matches('1'));
    }
    /** [contract:session-store/destroy-removes-session] */
    public function testBrowserDestroy(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        $this->browserSessions()->destroy($id);
        self::assertNull($this->browserSessions()->read($id));
    }
    /** [contract:session-store/never-advertises-max-age-without] */
    public function testBrowserAgeLimit(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        $this->browserClock()->advance($this->browserSessions()->maxAgeSeconds());
        self::assertNull($this->browserSessions()->read($id));
    }
    /** [contract:session-store/reports-max-age-was-built] */
    public function testBrowserMaxAge(): void
    {
        self::assertSame(60, $this->browserSessions()->maxAgeSeconds());
    }
    /** [contract:session-store/stops-reading-session-older-than] */
    public function testBrowserAge(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        $this->browserClock()->advance(59);
        self::assertNotNull($this->browserSessions()->read($id));
        $this->browserClock()->advance(2);
        self::assertNull($this->browserSessions()->read($id));
    }
    /** [contract:session-store/withrefreshlock-runs-refresh-session-time] */
    public function testBrowserRace(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        self::assertSame([0,1], $this->competeForSession($id, false));
        self::assertTrue($this->browserSessions()->read($id)?->tokens->accessToken->matches('2'));
    }
    /** [contract:session-store/withrefreshlock-runs-refresh-was-waiting] */
    public function testBrowserFailedHolder(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        self::assertSame([0,0], $this->competeForSession($id, true));
        self::assertTrue($this->browserSessions()->read($id)?->tokens->accessToken->matches('1'));
    }
    /** [contract:session-store/withrefreshlock-does-not-hold-up] */
    public function testBrowserParallel(): void
    {
        $one = $this->browserSessions()->create($this->browserData())->expose();
        $two = $this->browserSessions()->create($this->browserData())->expose();
        self::assertTrue($this->browserSessions()->withRefreshLock($one, fn() => $this->browserSessions()->withRefreshLock($two, fn() => $this->browserSessions()->read($two) !== null)));
    }
    /** [contract:session-store/withrefreshlock-lets-refresh-read-update] */
    public function testBrowserInside(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        $this->browserSessions()->withRefreshLock($id, function () use ($id): void {
            self::assertNotNull($this->browserSessions()->read($id));
            $this->browserSessions()->update($id, $this->browserData('1'));
        });
        self::assertTrue($this->browserSessions()->read($id)?->tokens->accessToken->matches('1'));
    }
    /** [contract:session-store/withrefreshlock-lets-refresh-destroy-session] */
    public function testBrowserInsideDelete(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        $this->browserSessions()->withRefreshLock($id, fn() => $this->browserSessions()->destroy($id));
        self::assertNull($this->browserSessions()->read($id));
    }
    /** [contract:session-store/withrefreshlock-releases-lock-refresh-throws] */
    public function testBrowserRelease(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        try {
            $this->browserSessions()->withRefreshLock($id, static fn() => throw new \DomainException());
        } catch (\DomainException) {
        }
        self::assertTrue($this->browserSessions()->withRefreshLock($id, fn() => $this->browserSessions()->read($id) !== null));
    }
    /** [contract:session-store/withrefreshlock-passes-lease-writes-session] */
    public function testBrowserLease(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        $next = $this->browserSessions()->withRefreshLock($id, fn(RefreshLeaseInterface $lease) => $lease->update($this->browserData('1')));
        self::assertTrue($this->browserSessions()->read($next->expose())?->tokens->accessToken->matches('1'));
    }
    private function staleBrowserLease(RefreshLeaseInterface $lease): void
    {
        try {
            $lease->update($this->browserData('old'));
            self::fail();
        } catch (\LogicException|\RuntimeException) {
        }
        try {
            $lease->destroy('refresh0');
            self::fail();
        } catch (\LogicException|\RuntimeException) {
        }
    }
    /** [contract:session-store/withrefreshlocks-lease-refuses-write-or] */
    public function testBrowserLeaseClosed(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        $old = $this->browserSessions()->withRefreshLock($id, static fn(RefreshLeaseInterface $lease) => $lease);
        $this->staleBrowserLease($old);
        self::assertTrue($this->browserSessions()->read($id)?->tokens->accessToken->matches('0'));
    }
    /** [contract:session-store/withrefreshlocks-lease-cannot-act-later] */
    public function testBrowserLeaseStale(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        $old = $this->browserSessions()->withRefreshLock($id, static fn(RefreshLeaseInterface $lease) => $lease);
        $this->browserSessions()->withRefreshLock($id, fn() => $this->staleBrowserLease($old));
        self::assertTrue($this->browserSessions()->read($id)?->tokens->accessToken->matches('0'));
    }
    /** [contract:session-store/withrefreshlocks-lease-destroys-session-only] */
    public function testBrowserLeaseConditional(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        $this->browserSessions()->withRefreshLock($id, function (RefreshLeaseInterface $lease) use ($id): void {
            $this->browserSessions()->update($id, $this->browserData('1'));
            self::assertFalse($lease->destroy('refresh0'));
            self::assertTrue($lease->destroy('refresh1'));
        });
        self::assertNull($this->browserSessions()->read($id));
    }
    /** [contract:session-store/withrefreshlocks-lease-never-restores-destroyed] */
    public function testBrowserNoResurrection(): void
    {
        $id = $this->browserSessions()->create($this->browserData())->expose();
        $this->browserSessions()->withRefreshLock($id, function (RefreshLeaseInterface $lease) use ($id): void {
            $this->browserSessions()->destroy($id);
            try {
                $lease->update($this->browserData('1'));
                self::fail();
            } catch (\RuntimeException) {
            }
        });
        self::assertNull($this->browserSessions()->read($id));
    }
}

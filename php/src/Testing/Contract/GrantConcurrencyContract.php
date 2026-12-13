<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Udibo\OAuth2\{GrantType,Secret};

/**
 * Exercise grant races on a fresh issuer with a public client, S256 codes and refresh rotation.
 * Implement the scheduling hook using independent workers or Fibers. The first claim
 * must have succeeded before the insertion barrier, with its transaction still open.
 * @phpstan-require-extends TestCase
 */
trait GrantConcurrencyContract
{
    /** Issue a new code, approved device credential or independent refresh family. */
    abstract protected function seedGrant(GrantType $type): Secret;
    /** Send a token request as the owning client. Advance the fixture clock by the polling interval before device polls. */
    abstract protected function redeemGrant(GrantType $type, #[\SensitiveParameter] Secret $value): ResponseInterface;
    /** Open a fresh store for the requested kind of contention. */
    abstract protected function prepareRace(bool $independent): void;
    /**
     * Run competing operations. Pause the first after its successful claim and before
     * insertion, or just before rotation when $before is true. Start the second while
     * paused. Report whether the second completed before releasing the first.
     * @template T
     * @param \Closure():T $first
     * @param \Closure():T $second
     * @return array{T,T,bool}
     */
    abstract protected function interleaveGrants(\Closure $first, \Closure $second, bool $before): array;
    /** Attempt an atomic store call with the preloaded parent and these candidate credentials. */
    abstract protected function claimParent(GrantType $type, #[\SensitiveParameter] Secret $parent, #[\SensitiveParameter] Secret $access, #[\SensitiveParameter] Secret $refresh): bool;
    /** Read whether the original code, device credential or refresh token remains live. */
    abstract protected function liveParent(GrantType $type, #[\SensitiveParameter] Secret $parent): bool;
    /** Query committed access token storage. */
    abstract protected function liveAccess(#[\SensitiveParameter] Secret $value): bool;
    /** Query committed refresh token storage. */
    abstract protected function liveRefresh(#[\SensitiveParameter] Secret $value): bool;
    /** Count refresh reuse events observed during this test. */
    abstract protected function reuseEvents(): int;

    /**
     * All access and refresh candidates generated in this race, including discarded ones.
     * @return array{list<Secret>,list<Secret>}
     */
    abstract protected function grantCandidates(): array;

    private function onlyWinnerLive(#[\SensitiveParameter] ResponseInterface $winner): void
    {
        [$access,$refresh] = $this->issuedCredentials($winner);
        [$accesses,$refreshes] = $this->grantCandidates();
        self::assertNotEmpty($accesses);
        self::assertNotEmpty($refreshes);
        self::assertTrue($this->liveAccess($access));
        self::assertTrue($this->liveRefresh($refresh));
        foreach ($accesses as $candidate) {
            self::assertSame($access->matches($candidate->expose()), $this->liveAccess($candidate));
        }
        foreach ($refreshes as $candidate) {
            self::assertSame($refresh->matches($candidate->expose()), $this->liveRefresh($candidate));
        }
    }

    /** @return array{Secret,Secret} */
    private function issuedCredentials(#[\SensitiveParameter] ResponseInterface $response): array
    {
        self::assertSame(200, $response->getStatusCode());
        $result = json_decode((string) $response->getBody(), depth: 16, flags: JSON_THROW_ON_ERROR);
        self::assertInstanceOf(\stdClass::class, $result);
        self::assertIsString($result->access_token);
        self::assertIsString($result->refresh_token);
        return [new Secret($result->access_token),new Secret($result->refresh_token)];
    }
    private function invalidGrant(#[\SensitiveParameter] ResponseInterface $response): void
    {
        self::assertSame(400, $response->getStatusCode());
        $error = json_decode((string) $response->getBody(), depth: 16, flags: JSON_THROW_ON_ERROR);
        self::assertInstanceOf(\stdClass::class, $error);
        self::assertSame('invalid_grant', $error->error);
        self::assertFalse(isset($error->access_token) || isset($error->refresh_token));
    }
    /** @return array{ResponseInterface,ResponseInterface} Held response followed by the competing response. */
    private function whileClaimed(GrantType $type, bool $independent = false, bool $before = false): array
    {
        $this->prepareRace($independent);
        $one = $this->seedGrant($type);
        $two = $independent ? $this->seedGrant($type) : $one;
        [$held,$other,$early] = $this->interleaveGrants(fn() => $this->redeemGrant($type, $one), fn() => $this->redeemGrant($type, $two), $before);
        if ($independent || $before) {
            self::assertTrue($early, 'An unrelated or unclaimed grant was blocked');
        }
        self::assertFalse($this->liveParent($type, $one));
        return [$held,$other];
    }
    private function competingClaims(GrantType $type): void
    {
        $this->prepareRace(false);
        $parent = $this->seedGrant($type);
        $a = new Secret('access-one');
        $b = new Secret('access-two');
        $ra = new Secret('refresh-one');
        $rb = new Secret('refresh-two');
        [$won,$lost] = $this->interleaveGrants(fn() => $this->claimParent($type, $parent, $a, $ra), fn() => $this->claimParent($type, $parent, $b, $rb), false);
        self::assertTrue($won);
        self::assertFalse($lost);
        self::assertFalse($this->liveParent($type, $parent));
        self::assertTrue($this->liveAccess($a));
        self::assertTrue($this->liveRefresh($ra));
        self::assertFalse($this->liveAccess($b));
        self::assertFalse($this->liveRefresh($rb));
    }

    /** [contract:code-exchange/revokes-exchanged-token-codes-own] */
    public function testOwnerCodeReplay(): void
    {
        $this->prepareRace(false);
        $type = GrantType::AuthorizationCode;
        $code = $this->seedGrant($type);
        [$access,$refresh] = $this->issuedCredentials($this->redeemGrant($type, $code));
        self::assertTrue($this->liveAccess($access));
        $this->invalidGrant($this->redeemGrant($type, $code));
        self::assertFalse($this->liveAccess($access));
        self::assertFalse($this->liveRefresh($refresh));
    }
    /** [contract:code-exchange/leaves-no-live-token-code] */
    public function testConcurrentReplayRevokesIssue(): void
    {
        [$won,$lost] = $this->whileClaimed(GrantType::AuthorizationCode);
        [$access,$refresh] = $this->issuedCredentials($won);
        $this->invalidGrant($lost);
        self::assertFalse($this->liveAccess($access));
        self::assertFalse($this->liveRefresh($refresh));
    }
    /** [contract:code-exchange/refuses-second-exchange-starts-first] */
    public function testSecondCodeClaim(): void
    {
        $this->competingClaims(GrantType::AuthorizationCode);
    }
    /** [contract:code-exchange/does-not-hold-exchange-another] */
    public function testIndependentCodeCompletes(): void
    {
        foreach ($this->whileClaimed(GrantType::AuthorizationCode, true) as $response) {
            [$access] = $this->issuedCredentials($response);
            self::assertTrue($this->liveAccess($access));
        }
    }
    /** [contract:device-code-exchange/refuses-second-exchange-starts-first] */
    public function testSecondDeviceClaim(): void
    {
        $this->competingClaims(GrantType::DeviceCode);
    }
    /** [contract:token-rotation/refuses-second-rotation-starts-first] */
    public function testSecondRotationClaim(): void
    {
        $this->competingClaims(GrantType::RefreshToken);
    }
    /** [contract:token-rotation/answers-refresh-loses-claim-concurrent] */
    public function testStaleParentLosesWithoutRevocation(): void
    {
        [$lost,$won] = $this->whileClaimed(GrantType::RefreshToken, before: true);
        $this->invalidGrant($lost);
        $this->onlyWinnerLive($won);
        self::assertSame(0, $this->reuseEvents());
    }
    /** [contract:token-rotation/answers-replay-arrives-rotation-held] */
    public function testInFlightRotationIsNotReuse(): void
    {
        [$won,$lost] = $this->whileClaimed(GrantType::RefreshToken);
        $this->invalidGrant($lost);
        $this->onlyWinnerLive($won);
        self::assertSame(0, $this->reuseEvents());
    }
    /** [contract:token-rotation/does-not-hold-rotation-another] */
    public function testIndependentFamilyCompletes(): void
    {
        foreach ($this->whileClaimed(GrantType::RefreshToken, true) as $response) {
            [, $refresh] = $this->issuedCredentials($response);
            self::assertTrue($this->liveRefresh($refresh));
        }
    }
}

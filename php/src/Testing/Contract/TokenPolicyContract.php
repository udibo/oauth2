<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientInterface, Scope, ScopeDecision, TokenPolicyInterface, UserInterface};

/**
 * Scope and expiry tests for application policy implementations.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait TokenPolicyContract
{
    /** @return TokenPolicyInterface<TClient,TUser> Fresh policy under test. */
    abstract protected function policy(): TokenPolicyInterface;

    /** @return TClient Registered fixture client. */
    abstract protected function policyClient(): ClientInterface;

    /** @return TUser Fixture resource owner. */
    abstract protected function policyUser(): UserInterface;

    /** Read the policy's clock. */
    abstract protected function policyNow(): \DateTimeImmutable;

    /** Override for a policy that uses a different scope vocabulary. */
    protected function supportedScope(): Scope
    {
        return new Scope('read');
    }

    /** [contract:token-policy/grants-supported-scope-client-user] */
    public function testSupportedScope(): void
    {
        $scope = $this->supportedScope();
        $decision = $this->policy()->acceptedScope($this->policyClient(), $this->policyUser(), $scope);
        self::assertTrue($decision === ScopeDecision::Accept || ($decision instanceof Scope && (string) $decision === (string) $scope));
    }

    /** [contract:token-policy/accepts-scope-client-no-user] */
    public function testSupportedClientScope(): void
    {
        self::assertNotSame(ScopeDecision::Reject, $this->policy()->acceptedScope($this->policyClient(), null, $this->supportedScope()));
    }

    /** [contract:token-policy/dates-access-expiry-after-now] */
    public function testAccessExpiry(): void
    {
        foreach ([$this->policyUser(), null] as $user) {
            $before = $this->policyNow();
            $expiry = $this->policy()->accessTokenExpiresAt($this->policyClient(), $user, $this->supportedScope());
            self::assertTrue($expiry === null || $expiry > $before);
        }
    }

    /** [contract:token-policy/dates-refresh-expiry-after-now] */
    public function testRefreshExpiry(): void
    {
        $before = $this->policyNow();
        $expiry = $this->policy()->refreshTokenExpiresAt($this->policyClient(), $this->policyUser(), $this->supportedScope());
        self::assertTrue($expiry === null || $expiry > $before);
    }

    /** [contract:token-policy/ends-family-after-anchor] */
    public function testFamilyExpiry(): void
    {
        $anchor = $this->policyNow();
        $expiry = $this->policy()->refreshTokenFamilyExpiresAt($this->policyClient(), $this->policyUser(), $anchor, $this->supportedScope());
        self::assertTrue($expiry === null || $expiry > $anchor);
    }
}

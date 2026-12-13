<?php

declare(strict_types=1);
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientRegistration,DefaultTokenPolicy,User};
use Udibo\OAuth2\Testing\Contract\TokenPolicyContract;
use Udibo\OAuth2\Testing\ManualClock;

final class PolicyTest extends TestCase
{
    /** @use TokenPolicyContract<ClientRegistration,User> */
    use TokenPolicyContract;
    protected function policy(): DefaultTokenPolicy
    {
        return new DefaultTokenPolicy(new ManualClock($this->policyNow()));
    }
    protected function policyNow(): DateTimeImmutable
    {
        return new DateTimeImmutable('2026-01-01T12:00:00Z');
    }
    protected function policyClient(): ClientRegistration
    {
        return new ClientRegistration('reports');
    }
    protected function policyUser(): User
    {
        return new User('42', 'alice');
    }
}

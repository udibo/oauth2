<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;
use Udibo\OAuth2\{AuthenticationContext, AccessTokenRequest, AccessTokenExtensions, ActorClaim, ClientInterface, ClientRegistration, DefaultTokenPolicy, GrantType, OpaqueTokenGenerator, TokenConfirmation, UserInterface};
use Udibo\OAuth2\Testing\Contract\{TokenGeneratorContract, TokenPolicyContract};
use Udibo\OAuth2\Testing\ManualClock;

final class TokenPolicyTest extends TestCase
{
    /** @use TokenPolicyContract<ClientInterface, UserInterface> */
    use TokenPolicyContract;
    /** @use TokenGeneratorContract<ClientInterface, UserInterface> */
    use TokenGeneratorContract;

    protected function policy(): DefaultTokenPolicy
    {
        return new DefaultTokenPolicy(new ManualClock($this->policyNow()));
    }

    protected function policyNow(): DateTimeImmutable
    {
        return new DateTimeImmutable('@1234');
    }

    protected function policyClient(): ClientInterface
    {
        return new ClientRegistration('test');
    }

    protected function policyUser(): UserInterface
    {
        return new class implements UserInterface {
            public function id(): string
            {
                return 'u1';
            }

            public function username(): string
            {
                return 'user1';
            }
        };
    }

    protected function generator(): OpaqueTokenGenerator
    {
        return new OpaqueTokenGenerator();
    }

    protected function generatorClient(): ClientInterface
    {
        return $this->policyClient();
    }

    protected function generatorUser(): UserInterface
    {
        return $this->policyUser();
    }

    public function testSpecDefaults(): void
    {
        /** @var array{defaults:list<array{name:string,value:int}>} $spec */
        $spec = Yaml::parseFile('../spec/defaults.yaml');
        $defaults = array_column($spec['defaults'], 'value', 'name');
        $client = $this->policyClient();
        $now = $this->policyNow();
        $policy = $this->policy();
        self::assertSame($defaults['access_token_lifetime'], $policy->accessTokenExpiresAt($client, null)->getTimestamp() - $now->getTimestamp());
        self::assertSame($defaults['refresh_token_lifetime'], $policy->refreshTokenExpiresAt($client, $this->policyUser())->getTimestamp() - $now->getTimestamp());
        $policy = new DefaultTokenPolicy(new ManualClock($now), 1, 2, 3);
        self::assertEquals($now->modify('+2 seconds'), $policy->refreshTokenFamilyExpiresAt($client, null, $now->modify('-1 second')));
    }

    public function testReferencesCannotChangeRegistration(): void
    {
        $grant = GrantType::ClientCredentials;
        $url = 'https://example.test/cb';
        $client = new ClientRegistration('0', [&$grant], [&$url]);
        $grant = GrantType::Password;
        $url = 'https://other.test';
        self::assertTrue($client->allows(GrantType::ClientCredentials));
        self::assertFalse($client->allows($grant));
        self::assertSame(['https://example.test/cb'], $client->registration()->redirectUris);
    }

    public function testMethodReferencesCannotChangeIssuance(): void
    {
        $method = 'pwd';
        $context = new AuthenticationContext(amr: [&$method]);
        $method = 'mfa';
        $extension = new AccessTokenExtensions(new ActorClaim('user', 'a'), new TokenConfirmation('thumbprint'));
        $request = new AccessTokenRequest($this->policyClient(), authenticationContext: $context, extensions: $extension);
        self::assertSame(['pwd'], $request->authenticationContext->amr);
        self::assertSame($extension, $request->extensions);
    }

    public function testInvalidConfiguration(): void
    {
        foreach ([
            static fn() => new ClientRegistration(''),
            static fn() => new ClientRegistration('a', ['client_credentials']),
            static fn() => new ClientRegistration('a', redirectUris: [1 => 'uri']),
            static fn() => new ClientRegistration('a', postLogoutRedirectUris: [1]),
            static fn() => new AuthenticationContext(amr: [1]),
            static fn() => new AuthenticationContext(amr: ['role' => 'test']),
            static fn() => new ActorClaim('', 'client'),
            static fn() => new TokenConfirmation(''),
            fn() => new DefaultTokenPolicy(new ManualClock($this->policyNow()), 1, 3, 2),
            fn() => new DefaultTokenPolicy(new ManualClock($this->policyNow()), PHP_INT_MAX),
        ] as $make) {
            try {
                $make();
                self::fail('Invalid configuration accepted');
            } catch (InvalidArgumentException $e) {
                self::assertNotSame('', $e->getMessage());
            }
        }
    }
}

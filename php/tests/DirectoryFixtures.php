<?php

declare(strict_types=1);

use Udibo\OAuth2\{AccessTokenFormat, ClientRegistration, GrantType, Secret, SigningAlgorithm, User};
use Udibo\OAuth2\Testing\Contract\{ClientServiceContract, UserServiceContract};

trait DirectoryFixtures
{
    use ClientServiceContract;
    use UserServiceContract;

    protected function registerUser(#[SensitiveParameter] Secret $password): User
    {
        $user = new User('u1', 'user1');
        $this->users()->add($user, $password);
        return $user;
    }

    protected function registerOwner(): User
    {
        return $this->registerUser(new Secret('correct'));
    }

    protected function registerClient(#[SensitiveParameter] ?Secret $secret = null, ?string $ownerUserId = null): ClientRegistration
    {
        $client = new ClientRegistration('client-1', [GrantType::ClientCredentials, GrantType::parse('urn:app:custom')], ['https://example.org/cb'], ['https://example.org/signout'], true, SigningAlgorithm::ES256, SigningAlgorithm::RS256, AccessTokenFormat::Jwt);
        $this->clients()->add($client, $secret, $ownerUserId);
        return $client;
    }

    public function testRegistrationSnapshot(): void
    {
        $client = $this->registerClient(new Secret('0'));
        self::assertEquals($client, $this->clients()->getAuthenticated('client-1', '0'));
    }
}

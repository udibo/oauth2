<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientInterface, Secret, UserInterface};
use Udibo\OAuth2\Store\ClientServiceInterface;

/**
 * Credential verification and owner resolution for a fresh client directory per test.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait ClientServiceContract
{
    /** @return ClientServiceInterface<TClient,TUser> Handle to the current directory. */
    abstract protected function clients(): ClientServiceInterface;

    /** @return TClient Add and return a fresh fixture client. */
    abstract protected function registerClient(#[\SensitiveParameter] ?Secret $secret = null, ?string $ownerUserId = null): ClientInterface;

    /** @return TUser Register an owner in the directory used by the client service. */
    abstract protected function registerOwner(): UserInterface;

    /** [contract:client-service/get/returns-undefined-unknown-id] */
    public function testUnknownClient(): void
    {
        self::assertNull($this->clients()->get('missing'));
    }

    /** [contract:client-service/get/returns-registered-client] */
    public function testRegisteredClient(): void
    {
        $id = $this->registerClient()->registration()->id;
        self::assertSame($id, $this->clients()->get($id)?->registration()->id);
    }

    /** [contract:client-service/getauthenticated/returns-public-client-without-secret] */
    public function testPublicClient(): void
    {
        $id = $this->registerClient()->registration()->id;
        self::assertSame($id, $this->clients()->getAuthenticated($id)?->registration()->id);
    }

    /** [contract:client-service/getauthenticated/returns-undefined-public-client-presents] */
    public function testUnissuedSecret(): void
    {
        $id = $this->registerClient()->registration()->id;
        self::assertNull($this->clients()->getAuthenticated($id, 'unissued'));
    }

    /** [contract:client-service/getauthenticated/returns-public-client-presented-secret] */
    public function testPublicEmptySecret(): void
    {
        $id = $this->registerClient()->registration()->id;
        self::assertSame($id, $this->clients()->getAuthenticated($id, '')?->registration()->id);
    }

    /** [contract:client-service/getauthenticated/returns-undefined-confidential-client-no] */
    public function testMissingSecret(): void
    {
        $id = $this->registerClient(new Secret('correct'))->registration()->id;
        self::assertNull($this->clients()->getAuthenticated($id));
        self::assertNull($this->clients()->getAuthenticated($id, ''));
    }

    /** [contract:client-service/getauthenticated/returns-undefined-confidential-client-wrong] */
    public function testWrongSecret(): void
    {
        $id = $this->registerClient(new Secret('correct'))->registration()->id;
        self::assertNull($this->clients()->getAuthenticated($id, 'wrong'));
    }

    /** [contract:client-service/getauthenticated/returns-undefined-placeholder-secret] */
    public function testRedactedSecret(): void
    {
        $id = $this->registerClient(new Secret('correct'))->registration()->id;
        self::assertNull($this->clients()->getAuthenticated($id, Secret::PLACEHOLDER));
    }

    /** [contract:client-service/getauthenticated/returns-confidential-client-matching-secret] */
    public function testConfidentialClient(): void
    {
        $id = $this->registerClient(new Secret('correct'))->registration()->id;
        self::assertSame($id, $this->clients()->getAuthenticated($id, 'correct')?->registration()->id);
    }

    /** [contract:client-service/getuser/resolves-nothing-client-registered-without] */
    public function testNoOwner(): void
    {
        $client = $this->registerClient();
        self::assertNull($this->clients()->getUser($client));
    }

    /** [contract:client-service/getuser/returns-associated-user-was-registered] */
    public function testRegisteredOwner(): void
    {
        $user = $this->registerOwner();
        $client = $this->registerClient(ownerUserId: $user->id());
        self::assertSame($user->id(), $this->clients()->getUser($client)?->id());
    }
}

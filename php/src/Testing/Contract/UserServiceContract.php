<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{Secret, UserInterface};
use Udibo\OAuth2\Store\UserServiceInterface;

/**
 * Verify a fresh directory with password authentication per test.
 * @template TUser of UserInterface
 * @phpstan-require-extends TestCase
 */
trait UserServiceContract
{
    /** @return UserServiceInterface<TUser> Handle to the current directory. */
    abstract protected function users(): UserServiceInterface;

    /** @return TUser Add and return a named user. */
    abstract protected function registerUser(#[\SensitiveParameter] Secret $password): UserInterface;

    /** [contract:user-service/get/returns-undefined-unknown-id] */
    public function testUnknownUser(): void
    {
        self::assertNull($this->users()->get('missing'));
    }

    /** [contract:user-service/get/returns-user-known-id] */
    public function testKnownUser(): void
    {
        $user = $this->registerUser(new Secret('correct'));
        $found = $this->users()->get($user->id());
        self::assertSame($user->id(), $found?->id());
        self::assertSame($user->username(), $found->username());
    }

    /** [contract:user-service/getauthenticated/returns-undefined-unknown-username] */
    public function testUnknownLogin(): void
    {
        self::assertNull($this->users()->getAuthenticated('missing', 'wrong'));
    }

    /** [contract:user-service/getauthenticated/returns-undefined-wrong-password] */
    public function testWrongPassword(): void
    {
        $name = $this->registerUser(new Secret('correct'))->username();
        self::assertNotNull($name);
        foreach (['wrong', '', Secret::PLACEHOLDER] as $password) {
            self::assertNull($this->users()->getAuthenticated($name, $password));
        }
    }

    /** [contract:user-service/getauthenticated/returns-user-username-password-match] */
    public function testPasswordLogin(): void
    {
        $user = $this->registerUser(new Secret('correct'));
        $name = $user->username();
        self::assertNotNull($name);
        $auth = $this->users()->getAuthenticated($name, 'correct');
        self::assertSame($user->id(), $auth?->id());
        self::assertSame($name, $auth->username());
    }
}

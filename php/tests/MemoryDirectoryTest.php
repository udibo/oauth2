<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ClientRegistration, Secret, User};
use Udibo\OAuth2\Store\{MemoryClientService, MemoryUserService};

require_once __DIR__ . '/DirectoryFixtures.php';

final class MemoryDirectoryTest extends TestCase
{
    use DirectoryFixtures;

    private MemoryUserService $users;
    private MemoryClientService $clients;

    protected function setUp(): void
    {
        $this->users = new MemoryUserService();
        $this->clients = new MemoryClientService($this->users);
    }

    protected function users(): MemoryUserService
    {
        return $this->users;
    }

    protected function clients(): MemoryClientService
    {
        return $this->clients;
    }

    public function testSharedSubjectNamespace(): void
    {
        $this->registerClient();
        try {
            $this->users->add(new User('client-1', 'one'), new Secret('test'));
            self::fail('User and client shared a subject');
        } catch (InvalidArgumentException $e) {
            self::assertNull($this->users->get('client-1'));
        }
        $other = new MemoryClientService($this->users);
        $this->expectException(InvalidArgumentException::class);
        $other->add(new ClientRegistration('client-1'));
    }

    public function testRefusedRegistrations(): void
    {
        $owner = $this->registerOwner();
        foreach ([
            fn() => $this->clients()->add(new ClientRegistration($owner->id())),
            fn() => $this->users()->add($owner, new Secret('duplicate')),
            fn() => $this->clients()->add(new ClientRegistration('other'), new Secret('')),
            static fn() => new User('', 'name'),
        ] as $invalid) {
            try {
                $invalid();
                self::fail('Invalid registration accepted');
            } catch (InvalidArgumentException $e) {
                self::assertNotSame('', $e->getMessage());
            }
        }
        $this->users->add(new User('other', 'other'), new Secret('test'));
        self::assertNotNull($this->users->get('other'));
    }
}

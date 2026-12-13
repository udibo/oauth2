<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;
use Udibo\OAuth2\Identity\{IdentityError, IdentityErrorCode, IdentityUser, PasswordCredential};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\{MemoryIdentitySessionService, MemoryIdentityUserStore};
use Udibo\OAuth2\Testing\ManualClock;

final class IdentityValueTest extends TestCase
{
    public function testIdentitySpecErrors(): void
    {
        $spec = Yaml::parseFile('../spec/identity.yaml');
        self::assertCount(count($spec['errors']), IdentityErrorCode::cases());
        foreach ($spec['errors'] as $entry) {
            $code = IdentityErrorCode::from($entry['code']);
            $required = $entry['retry_after'] === 'required';
            $error = new IdentityError($code, retryAfterMs: $required ? 1 : null);
            self::assertSame($entry['status'], $error->getCode());
            self::assertSame($entry['code'], $error->getMessage());
            foreach ($required ? [null,0,-1] : [1] as $invalid) {
                try {
                    new IdentityError($code, retryAfterMs: $invalid);
                    self::fail('Invalid retry delay accepted');
                } catch (InvalidArgumentException) {
                    self::assertTrue(true);
                }
            }
        }
    }

    public function testInvalidRegistrationInputs(): void
    {
        $store = new MemoryIdentityUserStore(new MemoryIdentitySessionService(new ManualClock(new DateTimeImmutable())));
        $credential = new PasswordCredential(new Secret('sample'), 'salt');
        foreach ([
            fn() => new PasswordCredential(new Secret(''), 'salt'),
            fn() => new IdentityUser('id', null, null),
            fn() => $store->create(['login' => []], $credential),
            fn() => $store->import(['email' => 'a@b.invalid'], new Secret('')),
            fn() => $store->setCredential('missing', $credential),
            fn() => $store->changeEmail('missing', 'a@b.invalid'),
        ] as $operation) {
            try {
                $operation();
                self::fail('Expected bad input to throw');
            } catch (InvalidArgumentException|OutOfBoundsException) {
                self::assertTrue(true);
            }
        }
        $user = $store->create(['username' => '0','email' => 'Zero@example.invalid'], $credential);
        self::assertSame('0', $user->username());
        self::assertNull($store->findByEmail('0'));
        self::assertFalse($store->replaceCredential('absent', null, $credential));
        $this->expectException(IdentityError::class);
        $store->create(['identifier' => 'Zero@example.invalid'], $credential);
    }
}

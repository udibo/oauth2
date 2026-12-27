<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{AuthenticationContext,ClientRegistration,Secret,SystemClock};
use Udibo\OAuth2\Bff\{SessionData,StoredSessionData};
use Udibo\OAuth2\Client\{MemoryTokenStorage,MemoryRefreshTokenStorage,StoredTokenBundle,TokenBundle};
use Udibo\OAuth2\Identity\{IdentifierResolver,Pbkdf2PasswordHasher};
use Udibo\OAuth2\Server\AuthenticationRequest;

require_once __DIR__ . '/Support.php';

final class ClientStorageAdapterTest extends TestCase
{
    use Refusals;
    public function testProviderSessionClaimsAreExplicitAtStorageAndBrowserBoundaries(): void
    {
        $now = new DateTimeImmutable('@1000');
        $tokens = new TokenBundle(new Secret('access'), 'Bearer', providerSession: new Secret('provider-id'));
        $claims = (object) ['sid' => 'provider-id','sub' => 'user'];
        $held = new SessionData($tokens, $now, $now, $claims);
        $saved = StoredSessionData::fromSession($held);
        $data = json_decode($saved->document()->expose(), flags: JSON_THROW_ON_ERROR);
        self::assertSame('provider-id', $claims->sid);
        self::assertSame($claims->sid, $data->sid);
        self::assertEquals($claims, $data->user);
        foreach ([$held, $saved->restore()] as $session) {
            self::assertTrue($session->user->sid->matches('provider-id'));
            self::assertStringNotContainsString('provider-id', print_r($session, true) . json_encode($session));
            self::assertEquals($claims, $session->userClaims());
        }
    }

    public function testStoredDocumentPrecisionAndRedaction(): void
    {
        $tokens = new MemoryTokenStorage();
        $refresh = new MemoryRefreshTokenStorage();
        $expires = new DateTimeImmutable('2026-05-10T03:04:05.123456+03:00');
        $values = [Secret::randomToken(), Secret::randomToken(), Secret::randomToken(), Secret::randomToken()];
        $bundle = new TokenBundle($values[0], 'DPoP', $expires, '0', $values[1], $values[2], '0', $values[3]);
        $tokens->set($bundle);
        $refresh->set($values[1]);
        self::assertSame($values[1], $refresh->get());
        $record = StoredTokenBundle::fromBundle($tokens->get());
        $restored = (new StoredTokenBundle($record->document()))->restore();
        self::assertSame('0', $restored->scope);
        self::assertSame('0', $restored->subject);
        self::assertEquals($expires, $restored->accessTokenExpiresAt);
        $future = new DateTimeImmutable("@300000000000");
        $recordFuture = StoredTokenBundle::fromBundle(new TokenBundle($values[0], "Bearer", $future));
        self::assertEquals($future, $recordFuture->restore()->accessTokenExpiresAt);
        foreach (['accessToken','refreshToken','idToken','providerSession'] as $i => $name) {
            self::assertTrue($restored->$name->matches($values[$i]->expose()));
            foreach ([$record, $tokens, $refresh] as $object) {
                self::assertStringNotContainsString($values[$i]->expose(), print_r($object, true) . json_encode($object));
            }
        }
        $tokens->clear();
        $refresh->clear();
        self::assertNull($tokens->get());
        self::assertNull($refresh->get());
        self::assertNull(StoredTokenBundle::fromBundle(new TokenBundle($values[0], 'Bearer'))->restore()->accessTokenExpiresAt);
    }

    public function testDocumentTypes(): void
    {
        foreach ([[], (object) [], (object) ['expires' => false],(object) ['expires' => 'bad'],(object) ['expires' => null,'sub' => [1]]] as $data) {
            if (is_object($data)) {
                $data->access = 'fixture';
                $data->type = 'Bearer';
            }
            try {
                (new StoredTokenBundle(new Secret(json_encode($data, JSON_THROW_ON_ERROR))))->restore();
                self::fail('Unexpected record type');
            } catch (UnexpectedValueException $e) {
                self::assertStringNotContainsString('fixture', $e->getMessage());
            }
        }
    }

    public function testValueConfiguration(): void
    {
        $now = (new SystemClock())->now();
        self::assertSame('UTC', $now->getTimezone()->getName());
        self::assertTrue((new AuthenticationContext($now))->isRecentlyAuthenticated(0, $now));
        self::assertFalse((new AuthenticationContext($now))->isRecentlyAuthenticated(-1, $now));
        $hasher = new Pbkdf2PasswordHasher();
        foreach ([
            static fn() => $hasher->generateSalt(0),
            static fn() => Secret::randomToken(-1),
            static fn() => new AuthenticationRequest([], -1, [], new ClientRegistration('app'), null, '/'),
        ] as $attempt) {
            self::assertNotSame('', $this->refusal($attempt, InvalidArgumentException::class)->getMessage());
        }
    }

    public function testLookupClosures(): void
    {
        $lookup = new IdentifierResolver(email: static fn(string $email) => $email, username: static fn(string $name) => $name);
        self::assertSame('0', $lookup('0'));
        self::assertSame('me@example.com', $lookup(' me@example.com '));
        self::assertNull($lookup('+123456789'));
    }
}

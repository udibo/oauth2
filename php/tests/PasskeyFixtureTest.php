<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Identity\{PasskeyAlgorithm,PasskeyRegistered,PasskeyRelyingParty,PasskeyService,PasskeyUser,PasskeyVerified};
use Udibo\OAuth2\Store\{MemoryPasskeyChallengeStore,MemoryPasskeyStore};
use Udibo\OAuth2\Testing\{ManualClock,TestPasskeyAuthenticator,TestPasskeyBytes};

final class PasskeyFixtureTest extends TestCase
{
    private const ORIGIN = 'https://example.test';

    public function testNativeSigningProviders(): void
    {
        $clock = new ManualClock(new DateTimeImmutable());
        $rp = new PasskeyRelyingParty('example.test', 'Test', [self::ORIGIN]);
        $user = new PasskeyUser('alice', 'Alice');
        foreach (PasskeyAlgorithm::cases() as $alg) {
            if ($alg === PasskeyAlgorithm::RS256 || (!in_array($alg, [PasskeyAlgorithm::ES256,PasskeyAlgorithm::EdDSA], true) && (PHP_VERSION_ID < 80400 || OPENSSL_VERSION_NUMBER < 0x30500000))) {
                try {
                    new TestPasskeyAuthenticator(self::ORIGIN, [$alg]);
                    self::fail('Accepted unavailable algorithm');
                } catch (InvalidArgumentException $e) {
                    self::assertStringContainsString('unavailable', $e->getMessage());
                }
                continue;
            }
            $service = new PasskeyService(new MemoryPasskeyStore(), new MemoryPasskeyChallengeStore($clock), $clock, algorithms: [$alg]);
            $browser = new TestPasskeyAuthenticator(self::ORIGIN, [$alg], countSignatures: true);
            $start = $service->startRegistration($rp, $user);
            $registration = $browser->register($start->options);
            self::assertInstanceOf(PasskeyRegistered::class, $service->finishRegistration($rp, $start->ceremonyId, $user->id, $registration), $alg->name);
            $first = $browser->credentials()[0];
            $login = $service->startAuthentication($rp, $user->id);
            $response = $browser->authenticate($login->options);
            self::assertInstanceOf(PasskeyVerified::class, $service->finishAuthentication($rp, $login->ceremonyId, $response, $user->id), $alg->name);
            self::assertSame(1, $first->signCount);
            self::assertSame(2, $browser->credentials()[0]->signCount);
            self::assertSame(['credentials' => $browser->credentials()], $browser->__debugInfo());
        }
    }

    public function testRelatedOriginIsAcceptedOnlyWhenListed(): void
    {
        $related = 'https://login.shop.example';
        foreach ([[[$related], []], [[self::ORIGIN], ['http://shop.example']], [[self::ORIGIN], ['https://shop.example/']]] as [$origins, $relatedOrigins]) {
            try {
                new PasskeyRelyingParty('example.test', 'Test', $origins, [], $relatedOrigins);
                self::fail('Accepted ' . json_encode([$origins, $relatedOrigins]));
            } catch (InvalidArgumentException) {
            }
        }
        self::assertSame(['http://tenant.app.localhost:3000'], (new PasskeyRelyingParty('example.test', 'Test', [self::ORIGIN], [], ['http://tenant.app.localhost:3000']))->relatedOrigins);
        $clock = new ManualClock(new DateTimeImmutable());
        $service = new PasskeyService(new MemoryPasskeyStore(), new MemoryPasskeyChallengeStore($clock), $clock);
        $browser = new TestPasskeyAuthenticator($related);
        $user = new PasskeyUser('alice', 'Alice');
        $plain = new PasskeyRelyingParty('example.test', 'Test', [self::ORIGIN]);
        $start = $service->startRegistration($plain, $user);
        self::assertNotInstanceOf(PasskeyRegistered::class, $service->finishRegistration($plain, $start->ceremonyId, $user->id, $browser->register($start->options)));
        $rp = new PasskeyRelyingParty('example.test', 'Test', [self::ORIGIN], [], [$related]);
        $start = $service->startRegistration($rp, $user);
        self::assertInstanceOf(PasskeyRegistered::class, $service->finishRegistration($rp, $start->ceremonyId, $user->id, $browser->register($start->options)));
    }

    public function testRejectsSerialization(): void
    {
        $this->expectException(LogicException::class);
        serialize(new TestPasskeyAuthenticator(self::ORIGIN));
    }

    public function testFixtureOptions(): void
    {
        $alg = PasskeyAlgorithm::ES256;
        $browser = new TestPasskeyAuthenticator(self::ORIGIN, [&$alg]);
        $alg = PasskeyAlgorithm::RS256;
        $options = ['challenge' => 'test','user' => ['id' => 'MA'],'rp' => ['id' => 'example.test'],'pubKeyCredParams' => [['alg' => -7]]];
        $browser->register($options, attestationFormat: 'packed', attestationStatement: ['alg' => -7,'sig' => new TestPasskeyBytes(str_repeat('x', 300)),'nested' => ['text' => 'ok'],'0' => 'zero'], topOrigin: self::ORIGIN);
        $login = ['challenge' => 'test','rpId' => 'example.test'];
        foreach ([
            fn() => $browser->authenticate($login, credentialId: 'absent'),
            fn() => $browser->register($options, attestationStatement: ['bad' => true]),
            fn() => $browser->register(['rp' => ['id' => '']] + $options),
            fn() => $browser->register(['pubKeyCredParams' => []] + $options),
        ] as $call) {
            try {
                $call();
                self::fail('Expected invalid options');
            } catch (InvalidArgumentException $failure) {
                self::assertNotSame('', $failure->getMessage());
            }
        }
    }
}

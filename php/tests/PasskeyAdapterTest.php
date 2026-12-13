<?php

declare(strict_types=1);
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\Identity\{AuthenticatorData,CborReader,CoseKey,IdentityError,IdentityErrorCode,PasskeyAlgorithm,PasskeyService,PasskeyRelyingParty,PasskeyUser,PasskeyVerifyFailureReason,ProtectionMode,RateLimitResult,RateLimiterInterface,WebAuthn};
use Udibo\OAuth2\Store\{MemoryPasskeyStore,MemoryPasskeyChallengeStore,PasskeyChallenge,PasskeyCeremonyKind};
use Udibo\OAuth2\Crypto\{Der,Jwk};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

final class PasskeyAdapterTest extends TestCase
{
    private function refused(Closure $read): void
    {
        try {
            $read();
            self::fail('Expected invalid input');
        } catch (InvalidArgumentException) {
            $this->addToAssertionCount(1);
        }
    }
    public function testBoundedDecoderPreservesTypes(): void
    {
        $map = (new CborReader(hex2bin('a201410061316130')))->item();
        self::assertSame("\0", $map->get(1)->bytes());
        self::assertSame('0', $map->get('1')->value);
        $this->refused(fn() => $map->get('1')->bytes());
        $this->refused(fn() => $map->get('missing'));
        foreach (['f8','f90000','61ff','9841','a14000','1bffffffffffffffff','9bffffffffffffffff','a20100180101'] as $hex) {
            $this->refused(fn() => (new CborReader(hex2bin($hex)))->item());
        }
        foreach (['f4','f5','f6','f7','f90000','fa00000000','fb0000000000000000','1bffffffffffffffff','62c3a9'] as $hex) {
            $reader = new CborReader(hex2bin($hex), false);
            $reader->item();
            $reader->finish();
            self::assertSame(strlen($hex) / 2, $reader->position());
        }
        $this->refused(fn() => AuthenticatorData::parse(str_repeat("\0", 32) . "\x80" . str_repeat("\0", 5)));
    }
    public function testCoseKeyImports(): void
    {
        foreach (['a10101','a40101032720062140','a501020326200121402240','a4010303390100204101214103','a5010203262001215820' . str_repeat('00', 32) . '225820' . str_repeat('00', 32),'a3010403262000'] as $hex) {
            $this->refused(fn() => CoseKey::read(hex2bin($hex)));
        }
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        foreach ([48 => 1312,49 => 1952,50 => 2592] as $index => $length) {
            $alg = PasskeyAlgorithm::from(-$index);
            $factory = fn() => new PasskeyService(new MemoryPasskeyStore(), new MemoryPasskeyChallengeStore($clock), $clock, algorithms: [$alg]);
            if (PHP_VERSION_ID < 80400 || OPENSSL_VERSION_NUMBER < 0x30500000) {
                $this->refused($factory);
                continue;
            }
            $factory();
            $der = Der::mlDsa($alg->algorithm(), random_bytes(32), true);
            $private = openssl_pkey_get_private("-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n");
            $pem = openssl_pkey_get_details($private)['key'];
            $public = substr(base64_decode(preg_replace('/-----.*?-----/', '', $pem), true), -$length);
            $key = CoseKey::read("\xa3\x01\x07\x03\x38" . chr($index - 1) . "\x20\x59" . pack('n', $length) . $public);
            self::assertTrue(openssl_sign('adapter', $signature, $private, 0));
            self::assertTrue($key->verify('adapter', $signature));
        }
    }
    public function testPhpConfiguration(): void
    {
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        $store = new MemoryPasskeyStore();
        $challenges = new MemoryPasskeyChallengeStore($clock);
        foreach ([[],[PasskeyAlgorithm::ES256,PasskeyAlgorithm::ES256],['ES256']] as $algorithms) {
            $this->refused(fn() => new PasskeyService($store, $challenges, $clock, algorithms: $algorithms));
        }
        $this->refused(fn() => new PasskeyUser(str_repeat('x', 65), 'label'));
        $this->refused(fn() => new PasskeyRelyingParty('', 'site', []));
        $this->refused(fn() => new PasskeyRelyingParty('example.org', 'site', ['https://%.example.org']));
        $this->refused(fn() => new PasskeyRelyingParty('[::1]', 'site', ['https://[0::1]']));
        self::assertSame('[::1]', (new PasskeyRelyingParty('[::1]', 'site', ['https://[::1]']))->id);
        $value = 'https://example.org';
        $rp = new PasskeyRelyingParty('example.org', 'site', [&$value]);
        $value = 'https://different.example.org';
        self::assertSame(['https://example.org'], $rp->origins);
    }
    public function testBoundedChallengeStorageAndStartWindow(): void
    {
        $clock = new ManualClock(new DateTimeImmutable('@1000'));
        $rp = new PasskeyRelyingParty('example.org', 'site', ['https://example.org']);
        $store = new MemoryPasskeyChallengeStore($clock, capacity: 2);
        $limits = new Udibo\OAuth2\Identity\DefaultRateLimiter(new Udibo\OAuth2\Store\MemoryRateLimitStore(), limit: 1);
        $service = new PasskeyService(new MemoryPasskeyStore(), $store, $clock, rateLimiter: $limits);
        $service->startAuthentication($rp, rateLimitKey: 'one');
        try {
            $service->startAuthentication($rp, rateLimitKey: 'one');
            self::fail();
        } catch (IdentityError $error) {
            self::assertSame(IdentityErrorCode::RateLimited, $error->error);
            self::assertGreaterThan(0, $error->retryAfterMs);
        }
        $service->startRegistration($rp, new PasskeyUser('42', 'test'), rateLimitKey: 'two');
        try {
            $service->startAuthentication($rp, rateLimitKey: 'three');
            self::fail();
        } catch (OverflowException $e) {
            self::assertStringContainsString('pending', $e->getMessage());
        }
        $clock->advance(301);
        $new = $service->startAuthentication($rp, rateLimitKey: 'four');
        self::assertNotNull($store->take($new->ceremonyId->expose()));
        foreach ([fn() => new MemoryPasskeyChallengeStore($clock, 0), fn() => $service->startAuthentication($rp, rateLimitKey: '')] as $invalid) {
            try {
                $invalid();
                self::fail();
            } catch (InvalidArgumentException $e) {
                self::assertNotSame('', $e->getMessage());
            }
        }
    }

    public function testLimiterAdapterFailures(): void
    {
        $clock = new ManualClock(new DateTimeImmutable('@0'));
        $rp = new PasskeyRelyingParty('example.org', 'site', ['https://example.org']);
        $limiter = new class implements RateLimiterInterface {
            public int $calls = 0;
            public function check(string $key): RateLimitResult
            {
                return match (++$this->calls) {
                    1 => throw new IdentityError(IdentityErrorCode::RateLimited, retryAfterMs: 55),2,4 => throw new RuntimeException(),default => new RateLimitResult(false, 0, 100, 100),
                };
            }
            public function reset(string $key): void
            {
                throw new RuntimeException();
            }
        };
        foreach ([55,1000,100,null,null] as $delay) {
            $service = new PasskeyService(new MemoryPasskeyStore(), new MemoryPasskeyChallengeStore($clock), $clock, rateLimiter: $limiter, protectionMode: $delay === null ? ProtectionMode::LogOnly : ProtectionMode::Enforce, onEvent: static fn() => throw new RuntimeException());
            try {
                $out = $service->finishAuthentication($rp, new Secret('missing'), (object) ['id' => $limiter->calls === 3 ? '*' : null], rateLimitKey: 'address');
                self::assertNull($delay);
                self::assertSame(PasskeyVerifyFailureReason::ExpiredChallenge, $out);
            } catch (IdentityError $error) {
                self::assertSame($delay, $error->retryAfterMs);
            }
        }
        self::assertSame(5, $limiter->calls);
        $limiter->calls = 0;
        $events = [];
        $service = new PasskeyService(new MemoryPasskeyStore(), new MemoryPasskeyChallengeStore($clock), $clock, rateLimiter: $limiter, protectionMode: ProtectionMode::LogOnly, onEvent: static function ($event) use (&$events) {
            $events[] = $event;
        });
        $service->startAuthentication($rp, rateLimitKey: 'peer');
        self::assertFalse($events[0]->enforced);
        self::assertSame(55, $events[0]->retryAfterMs);
    }
    public function testVerifierRejectsIncorrectPhpFieldTypes(): void
    {
        $case = json_decode(file_get_contents(__DIR__ . '/../../conformance/vectors/passkey-ceremonies.json'), flags: JSON_THROW_ON_ERROR)->cases[0];
        $rp = new PasskeyRelyingParty($case->relying_party->id, 'site', $case->relying_party->origins);
        $v = new WebAuthn($rp, new PasskeyChallenge($case->challenge->challenge, PasskeyCeremonyKind::Registration, $rp->id, new DateTimeImmutable('2100-01-01 UTC'), $case->user_id), false);
        $response = $case->response;
        $check = static fn() => $v->registration($response, PasskeyService::DEFAULT_ALGORITHMS);
        $client = json_decode(Jwk::decode($response->response->clientDataJSON));
        foreach ([new stdClass(),[null]] as $invalid) {
            $response->response->transports = $invalid;
            $this->refused($check);
        }
        $client->tokenBinding = 'wrong type';
        foreach ([false,Jwk::encode('[]'),Jwk::encode(json_encode($client))] as $invalid) {
            $response->response->clientDataJSON = $invalid;
            $this->refused($check);
        }
        $response->response = [];
        $this->refused($check);
    }
}

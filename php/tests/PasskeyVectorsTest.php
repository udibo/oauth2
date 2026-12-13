<?php

declare(strict_types=1);
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Udibo\OAuth2\Identity\{AuthenticatorData,PasskeyService,PasskeyUserVerification,PasskeyRegistered,PasskeyVerified,PasskeyRelyingParty};
use Udibo\OAuth2\Store\{Passkey,PasskeyChallenge,MemoryPasskeyStore,MemoryPasskeyChallengeStore,PasskeyCeremonyKind};
use Udibo\OAuth2\Crypto\Jwk;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

final class PasskeyVectorsTest extends TestCase
{
    public static function vectors(): iterable
    {
        foreach (['authenticator-data','ceremonies'] as $file) {
            foreach (json_decode(file_get_contents(__DIR__ . '/../../conformance/vectors/passkey-' . $file . '.json'), flags: JSON_THROW_ON_ERROR)->cases as $index => $case) {
                yield "passkey-$file/cases/$index " . $case->name => [$case];
            }
        }
    }
    #[DataProvider('vectors')]
    public function testVector(stdClass $case): void
    {
        if (isset($case->authenticator_data)) {
            try {
                $result = ['credential_public_key' => bin2hex(AuthenticatorData::parse(hex2bin($case->authenticator_data))->publicKey)];
            } catch (InvalidArgumentException) {
                $result = ['refused' => true];
            }
            self::assertSame((array) $case->expected->rust, $result);
            return;
        }
        $site = $case->relying_party;
        try {
            $rp = new PasskeyRelyingParty($site->id, 'Example', $site->origins);
        } catch (InvalidArgumentException) {
            self::assertTrue($case->expected->configuration_refused ?? false);
            return;
        }
        self::assertFalse(isset($case->expected->configuration_refused));
        $clock = new ManualClock(new DateTimeImmutable('@1700000000'));
        $store = new MemoryPasskeyStore();
        $challenges = new MemoryPasskeyChallengeStore($clock);
        $service = new PasskeyService($store, $challenges, $clock, userVerification: PasskeyUserVerification::from($case->user_verification));
        $c = $case->challenge;
        $id = new Secret('vector');
        // The negative cross-ceremony fixture contains an unbound registration,
        // a state the public challenge constructor deliberately cannot issue.
        $fixture = new ReflectionClass(PasskeyChallenge::class);
        $record = $fixture->newInstanceWithoutConstructor();
        foreach (['challenge' => $c->challenge,'ceremony' => PasskeyCeremonyKind::from($c->ceremony),'rpId' => $rp->id,'expiresAt' => new DateTimeImmutable('2100-01-01 UTC'),'userId' => $c->user_id ?? null] as $field => $value) {
            $fixture->getProperty($field)->setValue($record, $value);
        }
        $challenges->put($id->expose(), $record);
        if ($case->ceremony === 'registration') {
            $out = $service->finishRegistration($rp, $id, $case->user_id, $case->response);
            $actual = ['registered' => $out instanceof PasskeyRegistered];
        } else {
            $s = $case->stored;
            $store->addPasskey(new Passkey($s->credential_id, $s->user_id, $s->rp_id, Jwk::decode($s->public_key), $s->sign_count, [], '', $s->multi_device, false, 'Passkey', $clock->now()), 25);
            $out = $service->finishAuthentication($rp, $id, $case->response);
            $actual = ['valid' => $out instanceof PasskeyVerified];
        }
        if ($out instanceof BackedEnum) {
            $actual['reason'] = $out->value;
        } else {
            $key = $store->findPasskey($out->passkey->credentialId);
            self::assertSame($out->passkey->signCount, $key->signCount);
            $actual += ['credential_id' => $key->credentialId,'public_key' => Jwk::encode($key->publicKey),'sign_count' => $key->signCount,'multi_device' => $key->multiDevice,'backed_up' => $key->backedUp,'user_verified' => $out->userVerified,'transports' => $key->transports,'user_id' => $key->userId];
        }
        foreach ($case->expected as $field => $expected) {
            self::assertSame($expected, $actual[$field], $field);
        }
    }

    public function testSpecDefaultsAndRuleVectors(): void
    {
        $spec = \Symfony\Component\Yaml\Yaml::parseFile(__DIR__ . '/../../spec/passkeys.yaml');
        $cases = [];
        foreach (self::vectors() as [$case]) {
            self::assertArrayNotHasKey($case->name, $cases);
            $cases[$case->name] = true;
        }
        foreach ($spec['rules'] as $rule) {
            foreach ($rule['vectors'] ?? [] as $name) {
                self::assertArrayHasKey($name, $cases);
            }
        }
        $defaults = array_column($spec['defaults'], 'value', 'name');
        $clock = new ManualClock(new DateTimeImmutable('@1700000000'));
        $store = new MemoryPasskeyStore();
        $service = new PasskeyService($store, new MemoryPasskeyChallengeStore($clock), $clock);
        $rp = new PasskeyRelyingParty('example.org', 'Example', ['https://example.org']);
        $user = new \Udibo\OAuth2\Identity\PasskeyUser(str_repeat('x', $defaults['max_user_handle_bytes']), 'Account');
        $registration = $service->startRegistration($rp, $user)->options;
        $authentication = $service->startAuthentication($rp)->options;
        self::assertSame($defaults['challenge_ttl'] * 1000, $registration['timeout']);
        self::assertSame($registration['timeout'], $authentication['timeout']);
        self::assertSame($defaults['max_passkeys_per_user'], $service->maxPasskeysPerUser);
        self::assertSame($defaults['resident_key'], $registration['authenticatorSelection']['residentKey']);
        self::assertSame($defaults['registration_user_verification'], $registration['authenticatorSelection']['userVerification']);
        self::assertSame($defaults['authentication_user_verification'], $authentication['userVerification']);
        self::assertSame($defaults['attestation'], $registration['attestation']);
        self::assertSame($spec['algorithms']['default'], array_map(fn($entry) => \Udibo\OAuth2\Identity\PasskeyAlgorithm::from($entry['alg'])->algorithm(), $registration['pubKeyCredParams']));
        self::assertSame($spec['algorithms']['opt_in'], array_values(array_diff(array_map(fn($a) => $a->algorithm(), \Udibo\OAuth2\Identity\PasskeyAlgorithm::cases()), $spec['algorithms']['default'])));
        $store->addPasskey(new Passkey('c', $user->id, $rp->id, 'bytes', 0, [], '', false, false, 'Name', $clock->now()), 25);
        $label = str_repeat('🎵', $defaults['max_name_length']);
        self::assertTrue($service->renamePasskey($user->id, 'c', ' ' . $label . 'x'));
        self::assertSame($label, $store->findPasskey('c')->name);
    }
}

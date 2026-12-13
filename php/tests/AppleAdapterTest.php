<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Crypto\{Der,Jwk};
use Udibo\OAuth2\Identity\{AppleProvider,AppleClientSecretFactory,ExternalAuthError,ExternalAuthErrorCode,ExternalAuthorizationUrlInput,ExternalProfileInput};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

final class AppleAdapterTest extends TestCase
{
    public function testOpenSslAndClock(): void
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC,'curve_name' => 'prime256v1']);
        self::assertNotFalse($key);
        self::assertTrue(openssl_pkey_export($key, $pem));
        self::assertIsString($pem);
        $details = openssl_pkey_get_details($key);
        self::assertNotFalse($details);
        foreach ([$pem,str_replace(['-----BEGIN PRIVATE KEY-----','-----END PRIVATE KEY-----'], '', $pem)] as $input) {
            $clock = new ManualClock(new DateTimeImmutable('@100'));
            $factory = new AppleClientSecretFactory('team', 'kid', 'service', new Secret($input), $clock, 60, 10);
            $first = $factory();
            [$header,$claims,$sig] = explode('.', $first->expose());
            self::assertSame(1, openssl_verify($header . '.' . $claims, Der::signature(Jwk::decode($sig), 32), $details['key'], OPENSSL_ALGO_SHA256));
            self::assertSame(['iss' => 'team','iat' => 100,'exp' => 160,'aud' => 'https://appleid.apple.com','sub' => 'service'], json_decode(Jwk::decode($claims), true, flags: JSON_THROW_ON_ERROR));
            $clock->advance(49);
            self::assertNotSame($first, $factory->generate());
            self::assertSame($first, $factory());
            $clock->advance(1);
            $second = $factory();
            self::assertNotSame($first, $second);
            $clock->set(new DateTimeImmutable('@110'));
            self::assertNotSame($second, $factory());
        }
    }

    public function testConfigurationErrors(): void
    {
        $clock = new ManualClock(new DateTimeImmutable('@100'));
        $psr = $this->createMock(ClientInterface::class);
        $psr->expects(self::never())->method('sendRequest');
        $factory = new Psr17Factory();
        $http = new ClientHttp($psr, $factory, $factory);
        foreach ([static fn() => new AppleProvider('id', $http, $clock),static fn() => new AppleClientSecretFactory('team', 'kid', 'id', new Secret('key'), $clock, 0),static fn() => (new AppleClientSecretFactory('team', 'kid', 'id', new Secret('%%%'), $clock))(),static fn() => (new AppleClientSecretFactory('team', 'kid', 'id', new Secret('YWJj'), $clock))()] as $call) {
            try {
                $call();
                self::fail();
            } catch (ExternalAuthError $error) {
                self::assertSame(ExternalAuthErrorCode::Configuration, $error->error);
            }
        }
        foreach ([static fn() => new Secret(''),static fn() => throw new RuntimeException('private diagnostic'),static fn() => throw new ExternalAuthError('apple', ExternalAuthErrorCode::Configuration)] as $signer) {
            $provider = new AppleProvider('service', $http, $clock, clientSecret: $signer);
            self::assertSame('Apple', $provider->displayName());
            try {
                $provider->buildAuthorizationUrl(new ExternalAuthorizationUrlInput('https://app.test', new Secret('state'), []));
                self::fail();
            } catch (ExternalAuthError $error) {
                self::assertSame(ExternalAuthErrorCode::Configuration, $error->error);
            }
            try {
                $provider->fetchProfile(new ExternalProfileInput(new Secret('code'), 'https://app.test', nonce: new Secret('nonce')));
                self::fail();
            } catch (ExternalAuthError $error) {
                self::assertStringNotContainsString('private diagnostic', $error->getMessage());
            }
        }
    }
}

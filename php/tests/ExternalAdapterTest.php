<?php

declare(strict_types=1);
use Udibo\OAuth2\Identity\{GithubProvider,DiscordProvider,ExternalAuthorizationUrlInput};
use PHPUnit\Framework\TestCase;
use Nyholm\Psr7\{Response,Factory\Psr17Factory};
use Psr\Http\Client\ClientInterface;
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Identity\{ExternalAuthError,ExternalAuthErrorCode,ExternalAuthFlow,ExternalProfileInput,OAuth2ProfileMapping,OAuth2Provider,StoredExternalAuthTransient};
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Testing\ManualClock;

final class ExternalAdapterTest extends TestCase
{
    private function provider(string $body, ?string $userInfo = null): OAuth2Provider
    {
        $psr = $this->createStub(ClientInterface::class);
        $psr->method('sendRequest')->willReturnCallback(static fn() => new Response(200, [], $body));
        $factory = new Psr17Factory();
        return new OAuth2Provider('provider', 'Provider', 'https://site.test/start', 'https://site.test/token', 'client', new Secret('secret'), static fn(stdClass $data) => new OAuth2ProfileMapping($data->user), new ClientHttp($psr, $factory, $factory), ['default'], $userInfo, scopes: ['0']);
    }
    public function testPsrResponseAndStoredRoundTrip(): void
    {
        $provider = $this->provider("\xef\xbb\xbf" . '{"access_token":"opaque","user":"0"}');
        self::assertSame('Provider', $provider->displayName());
        $flow = new ExternalAuthFlow($provider, new ManualClock(new DateTimeImmutable('@0')));
        $start = $flow->start('https://site.test/callback');
        self::assertStringContainsString('scope=0', $start->url->expose());
        $document = StoredExternalAuthTransient::fromTransient($start->transient);
        self::assertStringNotContainsString($start->transient->state->expose(), print_r($document, true));
        $transient = $document->restore();
        $profile = $flow->finish('/callback?state=' . $transient->state->expose() . '&code=0#fragment', $transient);
        self::assertSame('0', $profile->subject);
        self::assertEquals(new stdClass(), $profile->raw);
        $this->expectException(InvalidArgumentException::class);
        new ExternalAuthFlow($provider, new ManualClock(new DateTimeImmutable('@0')), 0);
    }
    public function testStoredTypesAndTimes(): void
    {
        foreach (['[]','{}','{"state":"s","provider":"p","redirectUri":"url","createdAt":"today"}'] as $record) {
            try {
                (new StoredExternalAuthTransient(new Secret($record)))->restore();
                self::fail('Expected malformed record refusal');
            } catch (UnexpectedValueException) {
                $this->addToAssertionCount(1);
            }
        }
    }
    public function testProviderErrorsHideInputs(): void
    {
        foreach (['{"access_token":"invalid\nvalue"}','{"access_token":"[REDACTED]"}','[]'] as $body) {
            $provider = $this->provider($body, 'https://site.test/profile');
            try {
                $provider->fetchProfile(new ExternalProfileInput(new Secret('code-123'), 'https://site.test/callback'));
                self::fail('Expected a provider failure');
            } catch (ExternalAuthError $error) {
                self::assertTrue($error->upstream);
                self::assertNull($error->getPrevious());
                self::assertStringNotContainsString('code-123', $error->getMessage());
            }
        }
        $error = new ExternalAuthError("label\n", ExternalAuthErrorCode::NonceMismatch, true);
        self::assertStringNotContainsString("\n", $error->getMessage());
    }

    public function testSocialProviderConfiguration(): void
    {
        $factory = new Psr17Factory();
        $http = new ClientHttp($this->createStub(ClientInterface::class), $factory, $factory);
        foreach ([fn() => new GithubProvider('id', new Secret(''), $http),fn() => DiscordProvider::create('id', new Secret(''), $http)] as $create) {
            try {
                $create();
                self::fail('Expected missing client secret refusal');
            } catch (ExternalAuthError $error) {
                self::assertSame(ExternalAuthErrorCode::Configuration, $error->error);
            }
        }
        $github = new GithubProvider('id', new Secret('key'), $http);
        self::assertSame('GitHub', $github->displayName());
        $subject = new ReflectionMethod(GithubProvider::class, 'subject');
        self::assertSame('18446744073709551615', $subject->invoke(null, '18446744073709551615'));
        foreach ([$github,DiscordProvider::create('id', new Secret('key'), $http)] as $provider) {
            $request = new ExternalAuthorizationUrlInput('https://app.test/callback', new Secret('state'), [], nonce: new Secret('nonce-value'));
            self::assertStringNotContainsString('nonce-value', $provider->buildAuthorizationUrl($request)->expose());
        }
    }
}

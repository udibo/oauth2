<?php

declare(strict_types=1);
use PHPUnit\Framework\TestCase;
use Nyholm\Psr7\{ServerRequest,Factory\Psr17Factory};
use Udibo\OAuth2\Cli\{ProviderConfig,Provider};
use Udibo\OAuth2\{Secret,Pkce,SigningAlgorithm};
use Udibo\OAuth2\Testing\ManualClock;
use Udibo\OAuth2\Crypto\SigningKey;

final class ProviderTest extends TestCase
{
    private Provider $provider;
    private ManualClock $clock;
    private string $token;
    private array $cookies = [];
    protected function setUp(): void
    {
        $this->clock = new ManualClock(new DateTimeImmutable());
        $this->token = bin2hex(random_bytes(24));
        $this->boot(new ProviderConfig());
    }
    private function boot(ProviderConfig $config): void
    {
        $f = new Psr17Factory();
        $this->provider = new Provider($config, 'https://idp', new Secret($this->token), $this->clock, $f, $f);
    }
    private function call(string $path, int $status = 200, ?array $form = null, array $headers = [], ?string $method = null)
    {
        $headers['Cookie'] = implode('; ', $this->cookies);
        if ($form !== null) {
            $headers['Content-Type'] = 'application/x-www-form-urlencoded';
        }
        $r = $this->provider->handle(new ServerRequest($method ?? ($form === null ? 'GET' : 'POST'), 'https://idp' . $path, $headers, $form === null ? '' : http_build_query($form)));
        self::assertSame($status, $r->getStatusCode(), explode('?', $path)[0]);
        foreach ($r->getHeader('Set-Cookie') as $value) {
            self::assertStringContainsString('HttpOnly', $value);
            self::assertStringContainsString('Secure', $value);
            $this->cookies[explode('=', $value)[0]] = explode(';', $value)[0];
        }
        return $r;
    }
    private function admin(string $route, ?array $body = null, int $status = 200)
    {
        $r = $this->provider->handle(new ServerRequest($body === null ? 'GET' : 'POST', 'https://idp/__admin/' . $route, ['X-Admin-Token' => $this->token,'Content-Type' => 'application/json'], json_encode($body)));
        self::assertSame($status, $r->getStatusCode(), $route);
        self::assertSame('no-store', $r->getHeaderLine('Cache-Control'));
        return json_decode((string) $r->getBody());
    }
    public function testAdminRoutes(): void
    {
        $this->call('/__admin/state', 401);
        $this->call('/__admin/session', 405, null, ['X-Admin-Token' => $this->token]);
        $this->call('/authorize', 400, null, ['Host' => 'other.example']);
        $this->call('/authorize?client_id=x&client_id=y', 400);
        $this->admin('tokens', [], 400);
        $this->admin('session', ['username' => 'missing'], 400);
        $user = ['userId' => 'user-alice'];
        $this->admin('tokens', $user, 400);
        $body = $user + ['clientId' => 'dev-client'];
        $this->admin('tokens', $body + ['redirectUri' => 'https://invalid.example'], 400);
        $this->admin('tokens', $body + ['scope' => []], 400);
        $session = $this->admin('session', $user);
        self::assertSame('dev_idp_session', $session->cookie);
        $state = $this->admin('state');
        self::assertSame(1, $state->sessions);
        self::assertStringNotContainsString('dev-secret', json_encode($state));
        $tokens = $this->admin('tokens', $body);
        self::assertTrue(isset($tokens->access_token,$tokens->id_token,$tokens->refresh_token));
        $this->call('/userinfo', 200, null, ['Authorization' => 'Bearer ' . $tokens->access_token]);
        $this->admin('reset', []);
        self::assertSame(0, $this->admin('state')->sessions);
        $this->call('/userinfo', 401, null, ['Authorization' => 'Bearer ' . $tokens->access_token]);
    }
    public function testOidfFixture(): void
    {
        $config = new ProviderConfig(new Secret(file_get_contents(__DIR__ . '/../../conformance/oidf/idp.json')));
        $this->boot($config);
        $metadata = json_decode((string) $this->call('/.well-known/openid-configuration')->getBody());
        self::assertSame('https://idp', $metadata->issuer);
        self::assertContains('email', $metadata->claims_supported);
        $set = json_decode((string) $this->call('/jwks')->getBody());
        self::assertCount(2, $set->keys);
        $result = $this->admin('tokens', ['username' => 'alice@example.com','clientId' => 'conformance-client','scope' => 'openid email']);
        $claims = json_decode((string) $this->call('/userinfo', 200, null, ['Authorization' => 'Bearer ' . $result->access_token])->getBody());
        self::assertSame('alice@example.com', $claims->email);
        self::assertFalse(isset($claims->name));
        $header = explode('.', $result->id_token)[0];
        self::assertSame('RS256', json_decode(base64_decode(strtr($header, '-_', '+/')))->alg);
    }
    private function form(string $path): string
    {
        $page = $this->call($path);
        self::assertSame(1, preg_match('/name="form_token" value="([^"]+)"/', (string) $page->getBody(), $found));
        return $found[1];
    }
    public function testBrowser(): void
    {
        $q = '/authorize?' . http_build_query(['client_id' => 'dev-public-client','response_type' => 'code','state' => '0','redirect_uri' => 'http://localhost:3000/callback','scope' => 'openid','code_challenge_method' => 'S256','code_challenge' => Pkce::challenge(Pkce::generateVerifier())]);
        self::assertStringContainsString('error=login_required', $this->call($q . '&prompt=none', 302)->getHeaderLine('Location'));
        $this->call('/');
        $this->call('/login');
        $this->call('/consent', 405);
        $this->call('/__admin/reset', 415, [], ['X-Admin-Token' => $this->token]);
        $this->call('/token', 403, null, ['Origin' => 'https://other.example','Access-Control-Request-Method' => 'POST'], 'OPTIONS');
        $this->call('/jwks', 204, null, ['Origin' => 'http://localhost:3000','Access-Control-Request-Method' => 'GET'], 'OPTIONS');
        $user = ['username' => 'alice@example.com','password' => 'password'];
        $stale = $this->form($q);
        $this->cookies = [];
        $this->call('/login', 403, $user + ['form_token' => $stale]);
        $this->call('/login', 401, ['form_token' => $this->form($q),'username' => 'alice@example.com','password' => 'bad']);
        $post = $user + ['form_token' => $this->form($q)];
        self::assertSame($q, $this->call('/login', 303, $post)->getHeaderLine('Location'));
        $this->call('/login', 403, $post);
        self::assertStringContainsString('code=', $this->call($q, 302)->getHeaderLine('Location'));
        $this->form($q . '&max_age=0');
        $consent = $q . '&prompt=consent';
        self::assertStringContainsString('code=', $this->call($consent, 302)->getHeaderLine('Location'));
        $this->boot(new ProviderConfig(new Secret('{"consent":"prompt"}')));
        $this->cookies = [];
        $this->call('/login', 303, $user + ['form_token' => $this->form($q)]);
        foreach (['deny' => 'error=access_denied','approve' => 'code='] as $choice => $answer) {
            $this->call('/consent', 303, ['decision' => $choice,'form_token' => $this->form($consent)]);
            self::assertStringContainsString($answer, $this->call($consent, 302)->getHeaderLine('Location'));
        }
        self::assertStringContainsString('Invalid logout request', (string) $this->call('/end_session?post_logout_redirect_uri=https://invalid.example', 400)->getBody());
        self::assertStringContainsString('Signed out', (string) $this->call('/logout')->getBody());
        self::assertSame(0, $this->admin('state')->sessions);
        $this->call('/login', 303, $user + ['form_token' => $this->form($q)]);
        $this->clock->advance(86400);
        $this->form($q);
        $this->call('/authorize', 400, ['response_type' => 'code']);
    }
    public function testFixtureOptions(): void
    {
        $input = ['grants' => ['password' => true],'requirePKCE' => false,'consent' => 'prompt','corsOrigins' => ['https://app.example'],'clients' => [['id' => 'test','accessTokenFormat' => 'jwt','audience' => 'resource','redirectUris' => ['https://app.example/callback']]]];
        $key = SigningKey::generate(SigningAlgorithm::from('ES256'))->export();
        $this->boot(new ProviderConfig(new Secret(json_encode($input)), $key));
        $headers = ['Origin' => 'https://app.example','Access-Control-Request-Method' => 'POST'];
        self::assertSame('https://app.example', $this->call('/token', 204, null, $headers, 'OPTIONS')->getHeaderLine('Access-Control-Allow-Origin'));
        self::assertFalse($this->call('/__admin/state', 403, null, $headers)->hasHeader('Access-Control-Allow-Origin'));
        $tokens = $this->admin('tokens', ['clientId' => 'test','userId' => 'user-alice']);
        self::assertCount(3, explode('.', $tokens->access_token));
    }
    public function testInvalidConfig(): void
    {
        foreach (['[]','{"clients":[{"id":"a"}]}','{"clients":[{"id":"a","grants":[],"audience":"a"}]}','{"unknown":true}','{"grants":{"password":0}}','{"requirePKCE":null}','{"consent":"yes"}','{"signingKey":{},"signingAlgorithms":[]}','{"signingKey":[1]}','{"signingAlgorithms":[]}','{"port":-1}','{"issuer":false}','{"users":[{}]}','{"users":{}}','{"users":[{"claims":[]}]}','{"clients":[{"grants":["other"]}]}','{"signingAlgorithms":["ES256"],"clients":[{"id":"a","redirectUris":["https://example.org/"],"idTokenSignedResponseAlg":"RS256"}]}','{"scopesSupported":[1]}','{"corsOrigins":["https://app.example/a"]}'] as $input) {
            try {
                new ProviderConfig(new Secret($input));
                self::fail($input);
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
        $this->token = 'short';
        $this->expectException(InvalidArgumentException::class);
        $this->boot(new ProviderConfig());
    }
}

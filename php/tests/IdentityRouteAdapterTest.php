<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Response,ServerRequest};
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\StreamInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\Identity\{BreachedPasswordValidator,CaptchaDecision,CaptchaOutcome,CaptchaProviderInterface,CaptchaVerifyContext,CaptchaVerifyResult,DefaultRateLimiter,IdentityCsrfOptions,IdentityPaths,IdentityRoutes,IdentityService,Pbkdf2PasswordHasher,TokenFlowService};
use Udibo\OAuth2\Store\{MemoryIdentitySessionService,MemoryIdentityUserStore,MemoryRateLimitStore,MemoryTokenFlowStore};
use Udibo\OAuth2\Testing\ManualClock;
use Udibo\OAuth2\Secret;

final class IdentityRouteAdapterTest extends TestCase
{
    private Psr17Factory $factory;
    private IdentityService $identity;
    private RequestHandlerInterface $next;
    private array $messages = [];
    protected function setUp(): void
    {
        $this->factory = new Psr17Factory();
        $clock = new ManualClock(new DateTimeImmutable());
        $this->identity = new IdentityService(new MemoryIdentityUserStore(new MemoryIdentitySessionService($clock)), new Pbkdf2PasswordHasher(2), new DefaultRateLimiter(new MemoryRateLimitStore(), static fn() => 1000, 1, 1500), failedSignInFloorMs: 0, mailLimiter: new DefaultRateLimiter(new MemoryRateLimitStore()), tokens: new TokenFlowService(new MemoryTokenFlowStore(), $clock), delivery: function ($message) {
            $this->messages[] = $message;
        });
        $this->next = $this->createStub(RequestHandlerInterface::class);
        $this->next->method('handle')->willReturn(new Response(404));
    }
    private function routes(...$options): IdentityRoutes
    {
        return new IdentityRoutes($this->identity, $this->factory, $this->factory, ...$options);
    }
    public function testAHostEndingInADotReachesNoCallback(): void
    {
        $called = 0;
        $routes = $this->routes(sessionUserId: static function () use (&$called) {
            $called++;
            return null;
        });
        $send = fn(string $host) => $routes->process(new ServerRequest('POST', "https://$host/email/verify", ['Content-Type' => 'application/json'], '{"token":"t"}'), $this->next);
        foreach (['app.example.','app.example.:8443'] as $host) {
            $response = $send($host);
            self::assertSame(400, $response->getStatusCode());
            self::assertSame('invalid_request', json_decode((string) $response->getBody())->error);
        }
        self::assertSame(0, $called);
        $send('app.example');
        self::assertSame(1, $called);
        $routes->process(new ServerRequest('POST', 'http://app.example:8080/email/verify', ['Host' => 'app.example','Content-Type' => 'application/json'], '{"token":"t"}'), $this->next);
        self::assertSame(2, $called);
    }
    public function testMountsAndBrowserHeaders(): void
    {
        $routes = $this->routes(prefix: '/auth', csrf: new IdentityCsrfOptions(allowedOrigins: ['https://trusted.example']));
        self::assertCount(2, $routes->mountedPaths());
        self::assertFalse($routes->ownsPath('/auth/signin'));
        $request = new ServerRequest('POST', 'http://app.example/auth/password/reset-request');
        self::assertSame(404, $routes->process($request->withUri($this->factory->createUri('/other')), $this->next)->getStatusCode());
        self::assertSame(404, $routes->process($request->withMethod('GET'), $this->next)->getStatusCode());
        self::assertSame(403, $routes->process($request->withMethod('PUT')->withHeader('Sec-Fetch-Site', 'cross-site'), $this->next)->getStatusCode());
        foreach (['https://trusted.example' => 200,'https://app.example' => 200,'https://untrusted.example' => 403,'null' => 403] as $origin => $status) {
            self::assertSame($status, $routes->process($request->withHeader('Origin', $origin), $this->next)->getStatusCode());
        }
        self::assertSame(403, $routes->process($request->withHeader('Origin', ['https://trusted.example','https://trusted.example']), $this->next)->getStatusCode());
    }
    public function testPsrBodyAndCallbacks(): void
    {
        $session = null;
        $routes = $this->routes(onAuthenticated: static fn($request, $user, $action) => new Response(201, ['X-Action' => $action->value], $user->id()), sessionUserId: static function () use (&$session) {
            return $session;
        });
        $send = fn($path, $body, $type = 'application/json') => $routes->process(new ServerRequest('POST', 'https://app.example/' . $path, ['Content-Type' => $type], $body), $this->next);
        foreach (['[]','{}','{"password":null}','{'] as $body) {
            self::assertSame(400, $send('signup', $body)->getStatusCode());
        }
        self::assertSame(413, $send('signup', str_repeat('x', 65537))->getStatusCode());
        self::assertSame(422, $send('signup', '{"login":"bob","password":123}')->getStatusCode());
        $signup = $send('signup', '{"0":{},"login":"alice","email":"alice@example.org","__proto__":"ignore","password":"long enough"}');
        self::assertSame('signUp', $signup->getHeaderLine('X-Action'));
        $id = (string) $signup->getBody();
        $signin = $send('signin', 'identifier=alice&password=long+enough&ui.tag=1&__proto__=x', 'application/x-www-form-urlencoded; charset=UTF-8');
        self::assertSame('signIn', $signin->getHeaderLine('X-Action'));
        self::assertSame(401, $send('signin', '{"identifier":"alice","password":"wrong"}')->getStatusCode());
        self::assertSame('2', $send('signin', '{"identifier":"alice","password":"wrong"}')->getHeaderLine('Retry-After'));
        $this->identity->requestEmailVerification($id, 'alice@example.org');
        $token = json_encode(['token' => $this->messages[0]->token->expose()]);
        self::assertSame(401, $send('email/verify', $token)->getStatusCode());
        $session = 'other';
        self::assertSame(403, $send('email/verify', $token)->getStatusCode());
        $session = $id;
        self::assertSame(200, $send('email/verify', $token)->getStatusCode());
        self::assertSame(400, $send('email/verify', $token)->getStatusCode());
        self::assertSame(200, $send('password/reset-request', '{"email":"alice@example.org"}')->getStatusCode());
        $reset = json_encode(['token' => $this->messages[1]->token->expose(),'password' => 'replacement']);
        self::assertSame(200, $send('password/reset', $reset)->getStatusCode());
        self::assertSame(400, $send('password/reset', $reset)->getStatusCode());
    }
    public function testBadConfigurationAndStalledStream(): void
    {
        foreach ([fn() => $this->routes(prefix: '/bad/'),fn() => $this->routes(paths: new IdentityPaths(resetPassword: '/password/reset-request')),fn() => new IdentityPaths(signIn: 'no'),fn() => new IdentityCsrfOptions(allowedOrigins: ['https://app.example/'])] as $invalid) {
            try {
                $invalid();
                self::fail('Unexpected configuration');
            } catch (InvalidArgumentException $e) {
                self::assertNotSame('', $e->getMessage());
            }
        }
        $stream = $this->createStub(StreamInterface::class);
        $stream->method('read')->willReturn('');
        $stream->method('eof')->willReturn(false);
        $this->expectException(RuntimeException::class);
        $this->routes()->process((new ServerRequest('POST', '/password/reset'))->withBody($stream), $this->next);
    }
    public function testRangeTransport(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $password = new Secret('fixture password');
        $digest = strtoupper(sha1($password->expose()));
        $client->expects(self::exactly(4))->method('sendRequest')->willReturnCallback(static function ($request) use ($digest) {
            self::assertSame('/range/' . substr($digest, 0, 5), $request->getUri()->getPath());
            self::assertSame('true', $request->getHeaderLine('Add-Padding'));
            return new Response(200, [], "\xff\n" . substr($digest, 5) . ":2\r\n");
        });
        $validator = fn(...$options) => new BreachedPasswordValidator($client, $this->factory, $this->factory, ...$options);
        self::assertNotNull($validator()($password));
        self::assertNull($validator(threshold: 3)($password));
        self::assertNull($validator(maxResponseBytes: 1)($password));
        $events = [];
        self::assertNotNull($validator(failOpen: false, maxResponseBytes: 1, onEvent: static function ($event) use (&$events) {
            $events[] = $event;
        })($password));
        self::assertFalse($events[0]->failedOpen);
        $this->expectException(InvalidArgumentException::class);
        $validator(maxResponseBytes: 0);
    }
    public function testProviderAdapter(): void
    {
        $provider = $this->createMock(CaptchaProviderInterface::class);
        $context = new CaptchaVerifyContext(action: 'signin');
        $provider->expects(self::exactly(2))->method('verify')->willReturnCallback(static function (#[SensitiveParameter] Secret $token) {
            if ($token->expose() === 'offline') {
                throw new RuntimeException();
            }
            return new CaptchaVerifyResult(true, 0.8);
        });
        self::assertFalse(CaptchaOutcome::verify(null, null)->challenged);
        self::assertSame(CaptchaDecision::Fail, CaptchaOutcome::verify($provider, null)->decision);
        self::assertSame(0.8, CaptchaOutcome::verify($provider, new Secret('0'), $context)->score);
        $decision = CaptchaOutcome::verify($provider, new Secret('offline'), failOpen: false);
        self::assertTrue($decision->degraded);
        self::assertSame(CaptchaDecision::Fail, $decision->decision);
    }
    public function testSeekableStreamAndNumericJsonFields(): void
    {
        $clock = new ManualClock(new DateTimeImmutable());
        $seen = [];
        $policy = new \Udibo\OAuth2\Identity\PasswordPolicy(minLength: 1, validators: [static function (#[SensitiveParameter] Secret $value) use (&$seen) {
            $seen[] = $value->expose();
            return null;
        }]);
        $identity = new IdentityService(new MemoryIdentityUserStore(new MemoryIdentitySessionService($clock)), new Pbkdf2PasswordHasher(1), passwordPolicy: $policy);
        $routes = new IdentityRoutes($identity, $this->factory, $this->factory, static fn() => new Response(201));
        $values = ['-0','-1e21','1e400','1e-6','1.2e19','false','[1,null,2.5,true]','{}'];
        foreach ($values as $index => $json) {
            $body = '{"login":"p' . $index . '","password":' . $json . ',"0":{}}';
            $request = new ServerRequest('POST', '/signup', ['Content-Type' => 'application/json'], $body);
            $request->getBody()->getContents();
            self::assertSame(201, $routes->process($request, $this->next)->getStatusCode());
        }
        self::assertSame(['0','-1e+21','Infinity','0.000001','12000000000000000000','false','1,,2.5,true','[object Object]'], $seen);
    }
    public function testAllowedOriginReferencesAreDetached(): void
    {
        $origin = 'https://trusted.example';
        $csrf = new IdentityCsrfOptions(allowedOrigins: [&$origin]);
        $origin = 'https://other.example';
        self::assertFalse($csrf->accepts(new ServerRequest('POST', 'https://app.example', ['Origin' => $origin])));
    }
    public function testRangeAdapterFailureReporting(): void
    {
        $client = $this->createStub(ClientInterface::class);
        $client->method('sendRequest')->willReturn(new Response(503));
        $logger = $this->createMock(\Psr\Log\LoggerInterface::class);
        $logger->expects(self::once())->method('warning')->with('Range API responded 503')->willThrowException(new RuntimeException());
        $validator = new BreachedPasswordValidator($client, $this->factory, $this->factory, failOpen: false, onEvent: static fn() => throw new RuntimeException(), logger: $logger);
        self::assertNotNull($validator(new Secret('fixture')));
    }
    public function testRangeCountParser(): void
    {
        $client = $this->createMock(ClientInterface::class);
        $password = new Secret('fixture');
        $suffix = substr(strtoupper(sha1($password->expose())), 5);
        $cases = ['0x10' => true,'0o10' => true,'0b10' => true,'Infinity' => true,'' => false,'not a count' => false];
        $responses = [];
        foreach ($cases as $text => $_) {
            $responses[] = new Response(200, [], $suffix . ':' . $text);
        }
        $client->expects(self::exactly(count($cases)))->method('sendRequest')->willReturn(...$responses);
        $validator = new BreachedPasswordValidator($client, $this->factory, $this->factory);
        foreach ($cases as $expected) {
            self::assertSame($expected, $validator($password) !== null);
        }
    }
}

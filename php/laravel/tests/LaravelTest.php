<?php

declare(strict_types=1);

use Illuminate\Container\Container;
use Illuminate\Events\Dispatcher;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestFactoryInterface;
use Symfony\Component\HttpFoundation\{Request as FoundationRequest,Response};
use Udibo\OAuth2\Bridge\HttpFoundationBridge;
use Udibo\OAuth2\Laravel\{HandlerController,OAuth2Routes,OAuth2ServiceProvider,ResourceMiddleware};
use Udibo\OAuth2\Resource\{AuthenticatedContext,ResourceServer};
use Udibo\OAuth2\{ClientRegistration,Token,Secret,User};
use Udibo\OAuth2\Store\TokenReaderInterface;
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/../../conformance/FrameworkSuites.php';

final class LaravelTest extends TestCase
{
    use FrameworkSuites;
    private Container $container;
    private Router $router;
    private Psr17Factory $factory;

    protected function setUp(): void
    {
        $this->container = new Container();
        $this->factory = new Psr17Factory();
        $this->container->instance(\Illuminate\Contracts\Container\Container::class, $this->container);
        $this->container->instance(ServerRequestFactoryInterface::class, $this->factory);
        $this->router = new Router(new Dispatcher($this->container), $this->container);
        $this->container->instance(Router::class, $this->router);
        $this->container->instance(\Illuminate\Routing\Contracts\CallableDispatcher::class, new \Illuminate\Routing\CallableDispatcher($this->container));
        $provider = new OAuth2ServiceProvider($this->container);
        $provider->register();
        $provider->boot($this->router);
    }

    private function registerApp(): void
    {
        $register = require __DIR__ . '/../examples/routes.php';
        $register($this->router, $this->container->make(OAuth2Routes::class), 'test.handler');
    }

    protected function router(Harness $handler): Closure
    {
        $this->registerApp();
        $this->container->instance('test.handler', $handler);
        return function (FoundationRequest $incoming): Response {
            $request = Request::createFromBase($incoming);
            $this->container->instance(Request::class, $request);
            return $this->router->dispatch($request);
        };
    }

    public function testResourceAlias(): void
    {
        $this->registerApp();
        $reader = $this->createStub(TokenReaderInterface::class);
        $reader->method('getToken')->willReturn(new Token(new Secret('fixture'), new ClientRegistration('app'), new User('person')));
        $resource = new ResourceServer($reader, new ManualClock(new DateTimeImmutable()), $this->factory, $this->factory);
        $this->container->instance(ResourceServer::class, $resource);
        foreach (['Bearer fixture' => 200,'' => 401] as $header => $expected) {
            $stream = fopen('php://temp', 'rw+');
            fwrite($stream, '{"key":"value"}');
            $request = Request::create('https://app.test/api/me', server: ['CONTENT_TYPE' => 'application/json'], content: $stream);
            $request->headers->set('Authorization', $header);
            $this->container->instance(Request::class, $request);
            $reply = $this->router->dispatch($request);
            self::assertIsResource($stream);
            self::assertSame(['key' => 'value'], $request->toArray());
            self::assertSame($expected, $reply->getStatusCode());
            if ($expected === 200) {
                self::assertSame('person', $reply->getContent());
            } else {
                self::assertStringStartsWith('Bearer ', $reply->headers->get('WWW-Authenticate'));
            }
        }
        $request = Request::create('https://app.test/api/me', 'POST');
        $request->headers->set('Content-Type', ['text/plain','text/plain']);
        $response = $this->container->make(ResourceMiddleware::class)->handle($request, static fn() => self::fail());
        self::assertSame(400, $response->getStatusCode());
    }

    public function testBindings(): void
    {
        $this->expectException(LogicException::class);
        $this->container->make(HandlerController::class)(Request::create('/'), $this->container, new HttpFoundationBridge($this->factory));
    }

    public function testInvalidMethods(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->container->make(OAuth2Routes::class)->mount(['TRACE'], '/auth', 'app');
    }

    public function testMissingFactory(): void
    {
        $this->container->offsetUnset(ServerRequestFactoryInterface::class);
        $this->expectExceptionMessage('Install a PSR-17');
        $this->container->make(HttpFoundationBridge::class);
    }

    public function testPartialFactory(): void
    {
        $this->container->instance(ServerRequestFactoryInterface::class, $this->createStub(ServerRequestFactoryInterface::class));
        $this->expectExceptionMessage('Bind a complete');
        $this->container->make(HttpFoundationBridge::class);
    }

    public function testWrongHandler(): void
    {
        $this->registerApp();
        $this->container->instance('test.handler', new stdClass());
        $request = Request::create('/wrong');
        $this->container->instance(Request::class, $request);
        $this->expectExceptionMessage('PSR-15 request handler');
        $this->router->dispatch($request);
    }

    public function testIdentityPipelineAndImplicitHead(): void
    {
        $pipeline = require __DIR__ . '/../examples/identity.php';
        $identity = $this->createMock(\Psr\Http\Server\MiddlewareInterface::class);
        $server = $this->createStub(\Psr\Http\Server\RequestHandlerInterface::class);
        $identity->expects(self::once())->method('process')
            ->with(self::callback(static fn($request) => $request->getMethod() === 'HEAD'), self::identicalTo($server))
            ->willReturn($this->factory->createResponse(204));
        $this->container->instance('test.handler', $pipeline($identity, $server));
        $this->container->make(OAuth2Routes::class)->mount(['GET'], '/account', 'test.handler');
        $request = Request::create('/account', 'HEAD');
        $this->container->instance(Request::class, $request);
        self::assertSame(204, $this->router->dispatch($request)->getStatusCode());
    }

    public function testWorkerDispatchUsesCurrentContainer(): void
    {
        $this->router->group(['namespace' => 'App\Http\Controllers'], function (): void {
            $this->container->make(OAuth2Routes::class)->mount(['GET'], '/worker', 'worker');
        });
        foreach ([201, 202] as $status) {
            $scope = new Container();
            $scope->instance(\Illuminate\Contracts\Container\Container::class, $scope);
            $scope->instance(HttpFoundationBridge::class, new HttpFoundationBridge($this->factory));
            $handler = $this->createStub(\Psr\Http\Server\RequestHandlerInterface::class);
            $handler->method('handle')->willReturn($this->factory->createResponse($status));
            $scope->instance('worker', $handler);
            $request = Request::create('/worker');
            $scope->instance(Request::class, $request);
            $this->router->setContainer($scope);
            self::assertSame($status, $this->router->dispatch($request)->getStatusCode());
        }
    }
}

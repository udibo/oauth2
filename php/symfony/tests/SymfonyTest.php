<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestFactoryInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpFoundation\{Request,Response};
use Symfony\Component\HttpKernel\Controller\ContainerControllerResolver;
use Symfony\Component\Routing\{RequestContext,RouteCollection};
use Symfony\Component\Routing\Matcher\UrlMatcher;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Udibo\OAuth2\{ClientRegistration,Secret,Token,User};
use Udibo\OAuth2\Resource\{AuthenticatedContext,ResourceServer};
use Udibo\OAuth2\Store\TokenReaderInterface;
use Udibo\OAuth2\Symfony\{UdiboOAuth2Bundle,ResourceAuthenticator,OAuth2Routes};
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/../../conformance/FrameworkSuites.php';

final class SymfonyTest extends TestCase
{
    use FrameworkSuites;

    private function services(?Harness $handler = null, ?ResourceServer $resource = null): ContainerBuilder
    {
        $container = new ContainerBuilder();
        $container->setParameter("kernel.environment", "test");
        $container->setParameter("kernel.debug", false);
        $container->setParameter("kernel.build_dir", sys_get_temp_dir());
        $bundle = new UdiboOAuth2Bundle();
        $extension = $bundle->getContainerExtension();
        $container->registerExtension($extension);
        $container->set(ServerRequestFactoryInterface::class, new Psr17Factory());
        $config = require __DIR__ . '/../examples/config.php';
        if ($handler !== null) {
            $container->set('application.oauth', $handler);
        } else {
            unset($config['handlers']);
        }
        if ($resource !== null) {
            $container->set('application.api', $resource);
            $container->setAlias('api.authenticator', ResourceAuthenticator::class)->setPublic(true);
        } else {
            unset($config['resource_server']);
        }
        $container->loadFromExtension('udibo_oauth2', $config);
        $container->compile();
        return $container;
    }

    protected function router(Harness $handler): Closure
    {
        $resolver = new ContainerControllerResolver($this->services($handler));
        $routes = require __DIR__ . '/../examples/routes.php';
        $matcher = new UrlMatcher($routes, new RequestContext());
        return static function (Request $request) use ($resolver, $matcher): Response {
            $matcher->getContext()->fromRequest($request);
            $request->attributes->add($matcher->matchRequest($request));
            return $resolver->getController($request)($request);
        };
    }

    public function testFirewall(): void
    {
        $reader = $this->createStub(TokenReaderInterface::class);
        $factory = new Psr17Factory();
        $reader->method('getToken')->willReturn(new Token(new Secret('fixture'), new ClientRegistration('app'), new User('person')));
        $resource = new ResourceServer($reader, new ManualClock(new DateTimeImmutable()), $factory, $factory);
        $auth = $this->services(resource: $resource)->get('api.authenticator');
        $request = Request::create('https://app.test/api');
        $request->headers->set('Authorization', 'Bearer fixture');
        self::assertTrue($auth->supports($request));
        $passport = $auth->authenticate($request);
        $token = $auth->createToken($passport, 'api');
        self::assertSame('user:person', $token->getUserIdentifier());
        self::assertSame(['ROLE_OAUTH2'], $token->getRoleNames());
        self::assertNull($auth->onAuthenticationSuccess($request, $token, 'api'));
        self::assertInstanceOf(AuthenticatedContext::class, $request->attributes->get(AuthenticatedContext::class));
        $token->getUser()->eraseCredentials();
        self::assertSame(403, $auth->onAuthenticationFailure($request, new AuthenticationException())->getStatusCode());
        self::assertFalse($request->attributes->has(AuthenticatedContext::class));
        $request->headers->remove('Authorization');
        foreach ([401,400] as $expected) {
            if ($expected === 400) {
                $request->headers->set('Content-Type', ['text/plain','text/plain']);
            }
            try {
                $auth->authenticate($request);
                self::fail();
            } catch (AuthenticationException $e) {
                self::assertNull($e->getPrevious());
                $reply = $auth->onAuthenticationFailure($request, $e);
                self::assertSame($expected, $reply->getStatusCode());
                if ($expected === 401) {
                    self::assertStringStartsWith('Bearer ', $reply->headers->get('WWW-Authenticate'));
                }
            }
        }
    }

    public function testRouteName(): void
    {
        $this->expectException(InvalidArgumentException::class);
        OAuth2Routes::mount(new RouteCollection(), 'auth', '/test', ['GET'], '');
    }

    public function testMethods(): void
    {
        $this->expectException(InvalidArgumentException::class);
        OAuth2Routes::mount(new RouteCollection(), 'auth', '/test', [], 'server');
    }

    public function testPrincipalIdentifiers(): void
    {
        $reader = $this->createStub(TokenReaderInterface::class);
        $factory = new Psr17Factory();
        $client = new ClientRegistration('app');
        $broken = $this->createStub(\Udibo\OAuth2\UserInterface::class);
        $broken->method('id')->willThrowException(new RuntimeException('private diagnostic'));
        $long = str_repeat('x', 4097);
        $reader->method('getToken')->willReturn(
            new Token(new Secret('fixture'), $client),
            new Token(new Secret('fixture'), $client, new User($long)),
            new Token(new Secret('fixture'), $client, $broken),
        );
        $resource = new ResourceServer($reader, new ManualClock(new DateTimeImmutable()), $factory, $factory);
        $auth = $this->services(resource: $resource)->get('api.authenticator');
        $request = Request::create('https://app.test/api');
        $request->headers->set('Authorization', 'Bearer fixture');
        $storage = new \Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorage();
        $manager = new \Symfony\Component\Security\Http\Authentication\AuthenticatorManager(
            [$auth],
            $storage,
            new \Symfony\Component\EventDispatcher\EventDispatcher(),
            'api',
        );
        foreach (['client:app', 'sha256:' . hash('sha256', 'user:' . $long)] as $id) {
            $storage->setToken(null);
            self::assertTrue($manager->supports($request));
            self::assertNull($manager->authenticateRequest($request));
            self::assertSame($id, $storage->getToken()->getUserIdentifier());
        }
        $storage->setToken(null);
        self::assertTrue($manager->supports($request));
        $response = $manager->authenticateRequest($request);
        self::assertSame(500, $response->getStatusCode());
        self::assertStringNotContainsString('private diagnostic', $response->getContent());
        self::assertFalse($request->attributes->has(AuthenticatedContext::class));
        self::assertNull($storage->getToken());
    }
}

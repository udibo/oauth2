<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{Authorization,AuthorizationFailure,ClientRegistration,OAuth2Error,OrganizationRequirement,RequireConditions,Scope,Secret,Token};
use Udibo\OAuth2\Resource\{AuthenticatedContext,ResourceServer};
use Udibo\OAuth2\Store\TokenReaderInterface;
use Udibo\OAuth2\Testing\ManualClock;

final class AuthorizationAdapterTest extends TestCase
{
    private function server(?Closure $policy = null): ResourceServer
    {
        $factory = new Psr17Factory();
        return new ResourceServer($this->createStub(TokenReaderInterface::class), new ManualClock(new DateTimeImmutable()), $factory, $factory, satisfies: $policy);
    }

    public function testReferenceClaimConversion(): void
    {
        $server = $this->server();
        $process = proc_open(['node', 'scripts/authorization-interop.ts'], [['pipe', 'r'], ['pipe', 'w'], STDERR], $pipes, __DIR__ . '/..');
        self::assertIsResource($process);
        fclose($pipes[0]);
        $lines = stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        self::assertSame(0, proc_close($process));
        self::assertNotSame('', $lines);
        foreach (explode("\n", trim($lines)) as $line) {
            $case = json_decode($line, flags: JSON_THROW_ON_ERROR);
            $selector = $case->organization->organization ?? null;
            $organization = match (true) {
                !isset($case->organization) => null,
                $selector === null => OrganizationRequirement::any(),
                isset($selector->id) => OrganizationRequirement::byId($selector->id),
                default => OrganizationRequirement::bySlug($selector->slug),
            };
            $token = new Token(new Secret('fixture'), new ClientRegistration('app'), scope: isset($case->granted) ? new Scope($case->granted) : null, claims: $case->claims);
            $context = new AuthenticatedContext($token);
            $conditions = new RequireConditions(
                isset($case->required) ? new Scope($case->required) : null,
                $organization,
                $case->role ?? [],
                $case->orgRole ?? [],
                $case->permission ?? [],
            );
            self::assertSame($case->read, $context->authorization->hasScope('read'));
            $result = null;
            try {
                $server->assertAuthorized($context, $conditions);
            } catch (OAuth2Error $error) {
                $result = [$error->error->value, $error->detail];
            }
            self::assertSame($case->refusal, $result, $line);
        }
    }

    public function testTypedPolicyBoundary(): void
    {
        $context = new AuthenticatedContext(new Token(new Secret('fixture'), new ClientRegistration('app'), scope: new Scope('read')));
        foreach ([1, 'true', [], new stdClass(), false, true] as $result) {
            self::assertSame($result === true, $this->server(static fn() => $result)->hasScope($context, new Scope('write')));
        }
    }

    public function testDetachedLists(): void
    {
        $value = 'read';
        $auth = new Authorization(permissions: [&$value]);
        $required = new RequireConditions(permissions: [&$value]);
        $value = 'write';
        self::assertSame(['read'], $auth->permissions);
        self::assertSame(['read'], $required->permissions);
    }

    public function testInvalidConfiguration(): void
    {
        foreach ([
            static fn() => new Authorization(roles: ['name' => 'staff']),
            static fn() => new RequireConditions(roles: ['']),
            static fn() => new RequireConditions(permissions: [false]),
            static fn() => new AuthorizationFailure('organization', 'untyped'),
        ] as $invalid) {
            try {
                $invalid();
                self::fail('Accepted invalid condition');
            } catch (InvalidArgumentException $e) {
                self::assertNotSame('', $e->getMessage());
            }
        }
    }
}

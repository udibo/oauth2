<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{ErrorCode, NetworkAddress, OAuth2Error, Pkce, Scope, Secret, Text};
use Udibo\OAuth2\Testing\ManualClock;

final class PhpTest extends TestCase
{
    public function testSecretOutput(): void
    {
        $raw = bin2hex(random_bytes(24));
        $secret = new Secret($raw);
        ob_start();
        var_dump($secret);
        $dump = ob_get_clean();
        $db = new PDO('sqlite::memory:');
        $statement = $db->prepare('SELECT ?');
        $statement->execute([$secret]);
        $properties = [];
        foreach ((new ReflectionObject($secret))->getProperties() as $property) {
            $properties[$property->getName()] = $property->getValue($secret);
        }
        $logger = new class extends Psr\Log\AbstractLogger {
            public string $line = '';
            public function log($level, string|Stringable $message, array $context = []): void
            {
                $this->line = sprintf('%s %s %s', $level, $message, json_encode($context, JSON_THROW_ON_ERROR));
            }
        };
        $logger->info($secret, ['token' => $secret]);
        foreach ([$dump, $logger->line, json_encode($properties, JSON_THROW_ON_ERROR), print_r($properties, true), (string) $secret, print_r($secret, true), var_export($secret, true),
            json_encode(['token' => $secret]), serialize($secret), $statement->fetchColumn()] as $output) {
            self::assertStringNotContainsString($raw, $output);
            self::assertStringContainsString(Secret::PLACEHOLDER, $output);
        }
        self::assertFalse($secret == new Secret($raw));
        self::assertTrue($secret->matches($raw));
        self::assertFalse($secret->matches(Secret::PLACEHOLDER));
        self::assertFalse((new Secret(''))->matches(''));
        $this->expectException(LogicException::class);
        unserialize(serialize($secret));
    }

    public function testReservedPlaceholder(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new Secret(Secret::PLACEHOLDER);
    }

    public function testClockArithmeticAtDstChange(): void
    {
        $clock = new ManualClock(new DateTimeImmutable('2025-11-02 01:59:59 America/New_York'));
        $start = $clock->now();
        $clock->advance(1);
        self::assertSame(1, $clock->now()->getTimestamp() - $start->getTimestamp());
        $clock->set($start);
        self::assertSame($start, $clock->now());
        $this->expectException(InvalidArgumentException::class);
        $clock->advance(0);
    }

    public function testFormUtf8Replacement(): void
    {
        self::assertSame([['x', "���"]], Text::form('x=%ED%A0%80'));
    }

    public function testUpstreamThrowable(): void
    {
        $factory = new Psr17Factory();
        $error = OAuth2Error::upstream(ErrorCode::InvalidClient, 'untrusted');
        self::assertStringNotContainsString('untrusted', json_encode($error, JSON_THROW_ON_ERROR));
        self::assertSame(500, $error->toResponse($factory, $factory)->getStatusCode());
        self::assertSame(500, $error->toOAuthResponse($factory, $factory)->getStatusCode());
        $local = new OAuth2Error(ErrorCode::InvalidClient, previous: $error);
        self::assertSame('Basic realm="Service"', $local->toOAuthResponse($factory, $factory, true)->getHeaderLine('WWW-Authenticate'));
        self::assertSame($local, OAuth2Error::atBoundary(new Exception(previous: $local))->getPrevious()->getPrevious());
    }

    public function testPhpArrayKeyCoercion(): void
    {
        $numbers = new Scope('0 01 1');
        $larger = $numbers->union(new Scope('1 00'));
        self::assertSame('0 01 1 00', (string) $larger);
        self::assertTrue($larger->intersection($numbers)->equals(new Scope('1 01 0')));
        self::assertSame('00', (string) $larger->difference($numbers));
    }

    public function testInvalidIpInputs(): void
    {
        foreach (["::\0", '1.2.3.4.5', '089', '256.1.1.1', 'localhost'] as $input) {
            self::assertNull(NetworkAddress::normalize($input));
        }
        self::assertFalse(NetworkAddress::isPublic('bad'));
        self::assertFalse(NetworkAddress::isPublic("::\0"));
    }

    public function testVerifierTypeGuard(): void
    {
        self::assertTrue(Pkce::valid(Pkce::generateVerifier()->expose()));
        $this->expectException(InvalidArgumentException::class);
        Pkce::challenge(new Secret('too short'));
    }
}

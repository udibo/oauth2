<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{SealKey,Secret};
use Udibo\OAuth2\Bff\{CookieHeader,ProxyTarget,EncryptedCookieAuthRequestStorage,EncryptedCookieSessionStore};
use Udibo\OAuth2\Store\Database;
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/VectorRows.php';

final class BffVectorsTest extends TestCase
{
    public static function cookieHeaderRows(): iterable
    {
        foreach (VectorRows::load('bff-cookie-header', 'cases') as $id => [$case]) {
            yield $id => [$case];
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('cookieHeaderRows')]
    public function testCookieHeader(stdClass $case): void
    {
        self::assertSame($case->value, CookieHeader::read($case->cookie, $case->cookie_name), $case->name);
    }

    public static function proxyUrlRows(): iterable
    {
        foreach (VectorRows::load('bff-proxy-url', 'cases') as $id => [$case]) {
            yield $id => [$case];
        }
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('proxyUrlRows')]
    public function testProxyUrl(stdClass $case): void
    {
        try {
            $resolved = (new ProxyTarget($case->base))->resolve($case->request_url, $case->strip_prefix ?? '');
            self::assertSame($case->url ?? null, $resolved, $case->name);
        } catch (InvalidArgumentException $e) {
            self::assertSame($case->error ?? null, $e->getMessage(), $case->name);
        }
    }

    public static function sessionCookiesRows(): iterable
    {
        yield from VectorRows::load('bff-session-cookie', 'sealed', 'sealed_minimal', 'sealed_upgrade');
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('sessionCookiesRows')]
    public function testSessionCookies(string $sealed, string $set, stdClass $v, string $port): void
    {
        $key = new Secret($v->secret);
        $clock = new ManualClock(Database::instant($v->now_ms));
        $store = new EncryptedCookieSessionStore($key, $v->key_context, $clock);
        $reader = new SealKey($key, "udibo:oauth2:bff:session-cookie:v1:context:$v->key_context");
        $expected = match ($set) {
            'sealed' => $v->session,
            'sealed_upgrade' => $v->upgrade,
            default => $v->minimal,
        };

        $session = $store->read($sealed);
        self::assertNotNull($session, $port);
        $renewed = $store->update($sealed, $session)->expose();
        self::assertNotNull($store->read($renewed), $port);
        $written = $reader->unsealJson($renewed);
        self::assertSame($v->now_ms, $written->issuedAt);
        self::assertEquals($expected, $written->data, $port);
        $bad = $reader->unsealJson($v->sealed->typescript);
        $bad->data->refreshToken = false;
        self::assertNull($store->read($reader->sealJson($bad)));
        $clock->advance($store->maxAgeSeconds() + 1);
        self::assertNull($store->read($v->sealed->typescript));
    }

    public static function pendingCookiesRows(): iterable
    {
        yield from VectorRows::load('bff-auth-request-cookie', 'sealed');
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('pendingCookiesRows')]
    public function testPendingCookies(string $sealed, string $set, stdClass $v, string $port): void
    {
        $key = new Secret($v->secret);
        $clock = new ManualClock(Database::instant($v->now_ms));
        $store = new EncryptedCookieAuthRequestStorage($key, $v->key_context, $clock);
        $reader = new SealKey($key, "udibo:oauth2:bff:auth-request-cookie:v1:context:$v->key_context");

        $requests = $store->forRequest($sealed);
        $written = $reader->unsealJson($requests->cookie()->expose());
        foreach ($v->pending as $state => $expected) {
            $item = $requests->take($state);
            self::assertNotNull($item, $port);
            self::assertSame($expected->maxAge, $item->maxAge);
            self::assertTrue($item->codeVerifier->matches($expected->codeVerifier));
            self::assertSame($expected->createdAt, Database::ms($item->createdAt));
            self::assertSame($expected->returnTo ?? null, $item->returnTo);
            self::assertSame($expected->scope ?? null, $item->scope);
            self::assertSame($expected->replacesSession ?? null, $item->replacesSession?->expose());
            self::assertSame($expected->scopeForwarded ?? true, $item->scopeForwarded);
            self::assertEquals($expected, $written->$state);
        }
        self::assertNull($requests->cookie());
        $malformed = (object) ['bad' => ['createdAt' => $v->now_ms], 'expired' => ['createdAt' => $v->now_ms - 600000], '' => ['createdAt' => $v->now_ms]];
        self::assertNull($store->forRequest($reader->sealJson($malformed))->cookie());
    }
}

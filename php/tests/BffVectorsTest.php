<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{SealKey,Secret};
use Udibo\OAuth2\Bff\{CookieHeader,ProxyTarget,EncryptedCookieAuthRequestStorage,EncryptedCookieSessionStore};
use Udibo\OAuth2\Store\Database;
use Udibo\OAuth2\Testing\ManualClock;

final class BffVectorsTest extends TestCase
{
    private static function vector(string $name): stdClass
    {
        return json_decode(file_get_contents("../conformance/vectors/bff-$name.json"), flags: JSON_THROW_ON_ERROR);
    }

    public function testCookieHeader(): void
    {
        foreach (self::vector('cookie-header')->cases as $case) {
            self::assertSame($case->value, CookieHeader::read($case->cookie, $case->cookie_name), $case->name);
        }
    }

    public function testProxyUrl(): void
    {
        foreach (self::vector('proxy-url')->cases as $case) {
            try {
                $resolved = (new ProxyTarget($case->base))->resolve($case->request_url, $case->strip_prefix ?? '');
                self::assertSame($case->url ?? null, $resolved, $case->name);
            } catch (InvalidArgumentException $e) {
                self::assertSame($case->error ?? null, $e->getMessage(), $case->name);
            }
        }
    }

    public function testSessionCookies(): void
    {
        $v = self::vector('session-cookie');
        $key = new Secret($v->secret);
        $clock = new ManualClock(Database::instant($v->now_ms));
        $store = new EncryptedCookieSessionStore($key, $v->key_context, $clock);
        $reader = new SealKey($key, "udibo:oauth2:bff:session-cookie:v1:context:$v->key_context");
        foreach (['sealed' => $v->session,'sealed_minimal' => $v->minimal] as $set => $expected) {
            foreach ($v->$set as $port => $sealed) {
                $session = $store->read($sealed);
                self::assertNotNull($session, $port);
                $written = $reader->unsealJson($store->create($session)->expose());
                self::assertSame($v->now_ms, $written->issuedAt);
                self::assertEquals($expected, $written->data, $port);
            }
        }
        $bad = $reader->unsealJson($v->sealed->typescript);
        $bad->data->refreshToken = false;
        self::assertNull($store->read($reader->sealJson($bad)));
        $clock->advance($store->maxAgeSeconds() + 1);
        self::assertNull($store->read($v->sealed->typescript));
    }

    public function testPendingCookies(): void
    {
        $v = self::vector('auth-request-cookie');
        $key = new Secret($v->secret);
        $clock = new ManualClock(Database::instant($v->now_ms));
        $store = new EncryptedCookieAuthRequestStorage($key, $v->key_context, $clock);
        $reader = new SealKey($key, "udibo:oauth2:bff:auth-request-cookie:v1:context:$v->key_context");
        foreach ($v->sealed as $port => $sealed) {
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
        }
        $malformed = (object) ['bad' => ['createdAt' => $v->now_ms], 'expired' => ['createdAt' => $v->now_ms - 600000], '' => ['createdAt' => $v->now_ms]];
        self::assertNull($store->forRequest($reader->sealJson($malformed))->cookie());
    }
}

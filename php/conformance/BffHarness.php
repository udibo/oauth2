<?php

declare(strict_types=1);
use Nyholm\Psr7\Factory\Psr17Factory;
use Udibo\OAuth2\Bff\{Bff,BffProxy,EncryptedCookieAuthRequestStorage,EncryptedCookieSessionStore,MemorySessionStore,PdoSessionStore};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\{Secret,Scope};
use Udibo\OAuth2\Store\{MemoryAuthRequestStorage,MemoryDpopReplayStore,PdoAuthRequestStorage,PdoWindowStore};
use Udibo\OAuth2\Testing\ManualClock;

final class BffHarness
{
    private ?Bff $handler = null;
    private ?ManualClock $clock = null;
    public function __construct(private readonly ?PDO $db) {}
    public function reset(): void
    {
        $this->handler = null;
        if ($this->db !== null) {
            foreach (['windows','auth-requests','bff-sessions'] as $schema) {
                $this->db->exec(file_get_contents(__DIR__ . "/../schema/$schema.sql"));
            }
            foreach (['udibo_windows','udibo_requests','udibo_request_clients','udibo_bff_sessions'] as $table) {
                $this->db->exec("DELETE FROM $table");
            }
        }
    }
    public function build(stdClass $state): Bff
    {
        $time = new DateTimeImmutable('@' . $state->now);
        if ($this->handler !== null) {
            $this->clock->set($time);
            return $this->handler;
        }
        $c = $state->bff;
        $keys = ['' => ['issuer','client_id','client_secret','origin','session_store','scope','default_return_to','refresh_skew_seconds','cookie','csrf','rp_initiated_logout','api_upstream','api_prefix','backchannel_logout','resolve_user'],'cookie' => ['secure','same_site'],'csrf' => ['enabled'],'backchannel_logout' => ['max_body_bytes','replay'],'resolve_user' => ['sub']];
        foreach ($keys as $field => $allowed) {
            $object = $field === '' ? $c : ($c->$field ?? new stdClass());
            if (!$object instanceof stdClass || array_diff(array_keys((array) $object), $allowed) !== []) {
                throw new InvalidArgumentException('Unknown BFF option');
            }
        }
        if (!in_array($c->session_store ?? 'memory', ['memory','cookie'], true)) {
            throw new InvalidArgumentException('Unknown session storage');
        }
        $factory = new Psr17Factory();
        $clock = $this->clock = new ManualClock($time);
        $key = new Secret(hex2bin($state->key));
        $http = new ClientHttp(new FixtureHttp(), $factory, $factory);
        $origin = $c->origin ?? $state->origin;
        $cookie = ($c->session_store ?? 'memory') === 'cookie';
        $requests = $cookie ? null : ($this->db === null ? new MemoryAuthRequestStorage($clock) : new PdoAuthRequestStorage($this->db, $clock, 'fixture', $key));
        $storage = $cookie ? new EncryptedCookieSessionStore($key, $origin, $clock) : ($this->db === null ? new MemorySessionStore($clock) : new PdoSessionStore($this->db, $clock, 'fixture', $key));
        $replay = isset($c->backchannel_logout) ? ($this->db === null ? new MemoryDpopReplayStore($clock) : new PdoWindowStore($this->db, $clock)) : null;
        return $this->handler = new Bff(
            $origin,
            $c->issuer,
            $c->client_id,
            $http,
            $clock,
            $factory,
            $factory,
            new EncryptedCookieAuthRequestStorage($key, $origin, $clock, $requests),
            $storage,
            isset($c->client_secret) ? new Secret($c->client_secret) : null,
            isset($c->scope) ? new Scope($c->scope) : null,
            isset($c->api_upstream) ? new BffProxy($http, $c->api_upstream, $c->api_prefix ?? '/api') : null,
            secure: $c->cookie->secure ?? true,
            sameSite: $c->cookie->same_site ?? 'Lax',
            defaultReturnTo: $c->default_return_to ?? '/',
            csrf: $c->csrf->enabled ?? true,
            refreshSkewSeconds: $c->refresh_skew_seconds ?? 30,
            rpInitiatedLogout: $c->rp_initiated_logout ?? false,
            backchannelReplay: $replay,
            jwksCache: $replay === null ? null : new \FixtureKeyCache(),
            maxLogoutBytes: $c->backchannel_logout->max_body_bytes ?? 65536,
            resolveUser: isset($c->resolve_user) ? static fn() => (object) ['sub' => $c->resolve_user->sub] : null,
        );
    }
}

<?php

declare(strict_types=1);

use Udibo\OAuth2\Identity\{OidcProvider,GoogleProvider,AzpPolicy};
use Udibo\OAuth2\Client\MemoryDiscoveryCache;
use Nyholm\Psr7\{Factory\Psr17Factory,Uri};
use Psr\Http\Message\{RequestInterface,ResponseInterface};
use Udibo\OAuth2\{Secret,Text};
use Udibo\OAuth2\Client\{ClientAuthentication,ClientHttp,NetworkGuardInterface};
use Udibo\OAuth2\Identity\{GithubProvider,DiscordProvider,ExternalAuthFlow,ExternalProviderInterface,OAuth2Provider,OAuth2ProfileMapping,StoredExternalAuthTransient};
use Udibo\OAuth2\Store\Database;

/** Fixture state persists across HTTP requests. The connector checks its seeded clock. */
final class FixtureKeyCache implements \Psr\SimpleCache\CacheInterface
{
    private array $items = [];
    public function get(string $key, mixed $default = null): mixed
    {
        return $this->items[$key] ?? $default;
    }
    public function set(string $key, mixed $value, int|DateInterval|null $ttl = null): bool
    {
        $this->items[$key] = $value;
        return true;
    }
    public function delete(string $key): bool
    {
        unset($this->items[$key]);
        return true;
    }
    public function clear(): bool
    {
        $this->items = [];
        return true;
    }
    public function has(string $key): bool
    {
        return isset($this->items[$key]);
    }
    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        foreach ($keys as $key) {
            yield $key => $this->get($key, $default);
        }
    }
    public function setMultiple(iterable $values, int|DateInterval|null $ttl = null): bool
    {
        foreach ($values as $k => $v) {
            $this->set($k, $v, $ttl);
        }return true;
    }
    public function deleteMultiple(iterable $keys): bool
    {
        foreach ($keys as $key) {
            $this->delete($key);
        }return true;
    }
}
/** Route virtual HTTPS hosts exclusively to the runner's ephemeral loopback servers. */
final class ExternalFixture implements NetworkGuardInterface
{
    public array $unmapped = [];
    private array $records = [];
    private MemoryDiscoveryCache $discovery;
    private FixtureKeyCache $keys;
    public function __construct(private stdClass $config, private \Psr\Clock\ClockInterface $clock)
    {
        $this->discovery = new MemoryDiscoveryCache($clock);
        $this->keys = new FixtureKeyCache();
    }
    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        return $this->sendBounded($request, 10000, true);
    }
    public function sendBounded(#[SensitiveParameter] RequestInterface $request, int $timeoutMs, bool $allowPrivateNetwork): ResponseInterface
    {
        $uri = $request->getUri();
        $host = $uri->getAuthority();
        $target = $this->config->upstream->$host ?? null;
        if ($uri->getScheme() !== 'https' || $target === null) {
            $this->unmapped[] = $host;
            throw new RuntimeException('Unmapped fixture');
        }
        $url = (new Uri($target))->withPath($uri->getPath())->withQuery($uri->getQuery());
        return (new FixtureHttp())->sendBounded($request->withUri($url)->withHeader('X-Forwarded-Host', $host), $timeoutMs, true);
    }
    private function provider(): ExternalProviderInterface
    {
        $c = $this->config;
        $factory = new Psr17Factory();
        $http = new ClientHttp($this, $factory, $factory);
        if ($c->provider === 'apple') {
            return new \Udibo\OAuth2\Identity\AppleProvider($c->client_id, $http, $this->clock, $c->team_id, $c->key_id, new Secret($c->private_key), scopes: $c->scopes ?? ['name','email'], jwksCache: $this->keys);
        }
        $method = isset($c->token_endpoint_auth_method) ? ClientAuthentication::from($c->token_endpoint_auth_method) : null;
        if ($method !== null && !in_array($c->provider, ['oidc','oauth2'], true)) {
            throw new InvalidArgumentException('token_endpoint_auth_method goes with oidc or oauth2');
        }
        $secret = new Secret($c->client_secret ?? '');
        if ($c->provider === 'microsoft') {
            return new \Udibo\OAuth2\Identity\MicrosoftProvider($c->audience ?? '', $c->client_id, $http, $this->clock, $secret, scopes: $c->scopes ?? ['openid','email','profile'], discoveryCache: $this->discovery, jwksCache: $this->keys);
        }
        if (in_array($c->provider, ['google','oidc'], true)) {
            $options = ['discoveryCache' => $this->discovery,'jwksCache' => $this->keys,'azp' => AzpPolicy::from($c->azp ?? 'conditional')];
            if (isset($c->scopes)) {
                $options['scopes'] = $c->scopes;
            }
            if ($c->provider === 'google') {
                return GoogleProvider::create($c->client_id, $secret, $http, $this->clock, ...$options);
            }
            return new OidcProvider($c->issuer, $c->client_id, $http, $this->clock, isset($c->client_secret) ? $secret : null, ...$options, tokenEndpointAuthMethod: $method);
        }
        if ($c->provider === 'github') {
            return new GithubProvider($c->client_id, $secret, $http, ...(isset($c->scopes) ? [$c->scopes] : []));
        }
        if ($c->provider === 'discord') {
            return DiscordProvider::create($c->client_id, $secret, $http, ...(isset($c->scopes) ? [$c->scopes] : []));
        }
        if ($c->provider !== 'oauth2') {
            throw new LogicException('Unsupported provider');
        }
        $map = static function (stdClass $profile): OAuth2ProfileMapping {
            $id = $profile->id ?? null;
            $subject = is_string($id) || is_int($id) && abs($id) <= 9007199254740991 ? (string) $id : '';
            $text = fn($field) => is_string($profile->$field ?? null) ? $profile->$field : null;
            return new OAuth2ProfileMapping($subject, ($profile->email_verified ?? null) === true, $text('email'), $text('name'), $text('given_name'), $text('family_name'), $text('picture'));
        };
        return new OAuth2Provider('oauth2', 'Example', $c->authorization_endpoint, $c->token_endpoint, $c->client_id, $secret, $map, $http, $c->scopes ?? ['profile','email'], $c->userinfo_endpoint ?? null, $c->issuer ?? null, $c->require_iss ?? false, $c->uses_pkce ?? false, $c->scope_separator ?? ' ', (array) ($c->authorization_params ?? []), tokenEndpointAuthMethod: $method ?? ClientAuthentication::Post);
    }
    private function save(string $document): string
    {
        $key = bin2hex(random_bytes(16));
        $this->records[$key] = $document;
        return $key;
    }
    public function call(string $op, stdClass $args): array
    {
        $flow = new ExternalAuthFlow($this->provider(), $this->clock, $this->config->max_transient_age_ms ?? 600000);
        if ($op === 'external.start') {
            $start = $flow->start($args->redirect_uri, $args->scopes, $args->prompt);
            $uri = new Uri($start->url->expose());
            $query = [];
            foreach (Text::form($uri->getQuery()) as [$name,$value]) {
                $query[$name] = $value;
            }
            return ['url' => ['origin' => $uri->getScheme() . '://' . $uri->getAuthority(),'path' => $uri->getPath(),'query' => (object) $query],'transient' => $this->save(StoredExternalAuthTransient::fromTransient($start->transient)->document()->expose())];
        }
        $document = $this->records[$args->transient];
        if ($op === 'external.alter_transient') {
            $data = json_decode($document);
            foreach ($args->set as $key => $value) {
                $data->$key = $key === 'createdAt' ? Database::instant($value)->format('Y-m-d\TH:i:s.uP') : $value;
            }
            return ['transient' => $this->save(json_encode($data, JSON_THROW_ON_ERROR))];
        }
        $pairs = [];
        foreach ($args->params as $key => $values) {
            foreach ((array) $values as $value) {
                $pairs[] = urlencode($key) . '=' . urlencode($value);
            }
        }
        $profile = $flow->finish(implode('&', $pairs), (new StoredExternalAuthTransient(new Secret($document)))->restore());
        return ['provider' => $profile->provider,'subject' => $profile->subject,'email' => $profile->email,'email_verified' => $profile->emailVerified,'name' => $profile->name,'given_name' => $profile->givenName,'family_name' => $profile->familyName,'picture' => $profile->picture,'raw' => $profile->raw];
    }
}

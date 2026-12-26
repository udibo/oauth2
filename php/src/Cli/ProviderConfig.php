<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Cli;

use Udibo\OAuth2\{AccessTokenFormat,ClientRegistration,GrantType,Scope,Secret,SigningAlgorithm,User};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\Crypto\SigningKey;
use Udibo\OAuth2\Server\SigningKeys;

/** @internal Checked development provider fixture. */
final readonly class ProviderConfig
{
    /** @var list<array{User,Secret,\stdClass}> */
    public array $users;
    /** @var list<array{ClientRegistration,?Secret,?string,?string}> */
    public array $clients;
    /** @var list<string> */
    public array $origins;
    public SigningKeys $keys;
    public Scope $scopes;
    public bool $requirePkce;
    public bool $consent;
    public int $lifetimeSeconds;
    /** @var array<string,bool> */
    public array $grants;
    public string $host;
    public int $port;
    public ?string $issuer;
    public function __construct(#[\SensitiveParameter] ?Secret $json = null, #[\SensitiveParameter] ?Secret $signingKey = null)
    {
        $data = $json === null ? self::defaults() : json_decode($json->expose(), depth: 32, flags: JSON_THROW_ON_ERROR);
        self::check($data, ['issuer','hostname','port','consent','requirePKCE','scopesSupported','accessTokenLifetime','grants','signingKey','signingAlgorithms','users','clients','corsOrigins']);
        $this->issuer = self::optional($data, 'issuer');
        $this->host = self::optional($data, 'hostname') ?? '127.0.0.1';
        $this->port = self::number($data, 'port', 9000, 0, 65535);
        $this->lifetimeSeconds = self::number($data, 'accessTokenLifetime', 3600, 1, 315360000);
        $this->scopes = new Scope(implode(' ', self::strings($data->scopesSupported ?? ['openid','profile','email','offline_access'])));
        $origins = self::strings($data->corsOrigins ?? []);
        foreach ($origins as $origin) {
            ClientHttp::endpoint($origin);
            if (parse_url($origin, PHP_URL_PATH) !== null || str_contains($origin, '?')) {
                throw new \InvalidArgumentException('Expected an exact CORS origin');
            }
        }
        if (!in_array($data->consent ?? 'auto', ['auto','prompt'], true) || !is_bool($data->requirePKCE ?? true)) {
            throw new \InvalidArgumentException('Invalid interaction setting');
        }
        $this->consent = ($data->consent ?? 'auto') === 'prompt';
        $this->requirePkce = $data->requirePKCE ?? true;
        $grants = ['authorization_code' => true,'refresh_token' => true,'client_credentials' => true,'password' => false];
        $overrides = $data->grants ?? new \stdClass();
        self::check($overrides, array_keys($grants));
        foreach ($grants as $name => $enabled) {
            $value = $overrides->$name ?? $enabled;
            if (!is_bool($value)) {
                throw new \InvalidArgumentException('Expected boolean grant switches');
            }
            $grants[$name] = $value;
        }
        $this->grants = $grants;
        if (isset($data->signingKey,$data->signingAlgorithms)) {
            throw new \InvalidArgumentException('Choose either private keys or algorithms');
        }
        $key = $signingKey === null ? ($data->signingKey ?? null) : json_decode($signingKey->expose(), depth: 16, flags: JSON_THROW_ON_ERROR);
        $current = [];
        if ($key === null) {
            if ($signingKey !== null) {
                throw new \InvalidArgumentException('Missing signing key');
            }
            foreach (self::strings($data->signingAlgorithms ?? ['ES256', 'RS256']) as $alg) {
                $current[] = SigningKey::generate(SigningAlgorithm::from($alg));
            }
        } else {
            foreach (is_array($key) ? $key : [$key] as $input) {
                if (!$input instanceof \stdClass) {
                    throw new \InvalidArgumentException('Invalid private JWK');
                }
                $current[] = new SigningKey($input);
            }
        }
        if ($current === []) {
            throw new \InvalidArgumentException('Missing current keys');
        }
        $this->keys = new SigningKeys($current);
        $users = [];
        foreach (self::rows($data->users ?? self::defaults()->users) as $row) {
            self::check($row, ['id','username','password','claims']);
            $profile = $row->claims ?? new \stdClass();
            if (!$profile instanceof \stdClass) {
                throw new \InvalidArgumentException('Expected user claims');
            }
            $username = self::required($row, 'username');
            $profile->preferred_username ??= $username;
            $users[] = [new User(self::optional($row, 'id') ?? $username, $username),new Secret(self::required($row, 'password')),$profile];
        }
        $this->users = $users;
        $clients = [];
        foreach (self::rows($data->clients ?? self::defaults()->clients) as $row) {
            self::check($row, ['id','secret','redirectUris','postLogoutRedirectUris','grants','ownerUserId','accessTokenFormat','audience','idTokenSignedResponseAlg','accessTokenSignedResponseAlg']);
            $allowed = [];
            foreach (self::strings($row->grants ?? ['authorization_code','refresh_token']) as $name) {
                if (!array_key_exists($name, $grants)) {
                    throw new \InvalidArgumentException('Unsupported grant');
                }
                $allowed[] = GrantType::from($name);
            }
            $secret = self::optional($row, 'secret');
            $id = self::required($row, 'id');
            $redirects = self::strings($row->redirectUris ?? []);
            $logout = self::strings($row->postLogoutRedirectUris ?? []);
            $format = AccessTokenFormat::from(self::optional($row, 'accessTokenFormat') ?? 'opaque');
            if ($redirects === [] && in_array(GrantType::AuthorizationCode, $allowed, true)) {
                throw new \InvalidArgumentException('Authorization code clients require redirectUris');
            }
            if ($format === AccessTokenFormat::Opaque && (isset($row->audience) || isset($row->accessTokenSignedResponseAlg))) {
                throw new \InvalidArgumentException('Only JWTs use an audience or signing algorithm');
            }
            $logout = array_values(array_unique([...$redirects,...$logout]));
            foreach ($logout as $url) {
                $parts = parse_url($url);
                if (isset($parts['host'],$parts['scheme']) && in_array($parts['scheme'], ['https','http'], true) && !isset($parts['user'])) {
                    $origins[] = $parts['scheme'] . '://' . strtolower($parts['host']) . (isset($parts['port']) ? ':' . $parts['port'] : '');
                }
            }
            $client = new ClientRegistration($id, $allowed, $redirects, $logout, idTokenSignedResponseAlg: $this->algorithm($row, 'idTokenSignedResponseAlg'), accessTokenSignedResponseAlg: $this->algorithm($row, 'accessTokenSignedResponseAlg'), accessTokenFormat: $format);
            $clients[] = [$client,$secret === null ? null : new Secret($secret),self::optional($row, 'ownerUserId'),$format === AccessTokenFormat::Jwt ? (self::optional($row, 'audience') ?? $id) : null];
        }
        $this->clients = $clients;
        $this->origins = array_values(array_unique($origins));
    }
    private function algorithm(#[\SensitiveParameter] \stdClass $row, string $name): ?SigningAlgorithm
    {
        $alg = self::optional($row, $name);
        if ($alg === null) {
            return null;
        }
        if (!in_array($alg, $this->keys->algorithms(), true)) {
            throw new \InvalidArgumentException('No current key for client algorithm');
        }
        return SigningAlgorithm::from($alg);
    }
    private static function defaults(): \stdClass
    {
        $redirects = array_map(static fn(int $port) => "http://localhost:$port/callback", [3000,5173,8000]);
        return (object) ['users' => [(object) ['id' => 'user-alice','username' => 'alice@example.com','password' => 'password','claims' => (object) ['name' => 'Alice Example','email' => 'alice@example.com','email_verified' => true]]],
            'clients' => [(object) ['id' => 'dev-client','secret' => 'dev-secret','grants' => ['authorization_code','refresh_token','client_credentials'],'ownerUserId' => 'user-alice','redirectUris' => $redirects],(object) ['id' => 'dev-public-client','redirectUris' => $redirects]]];
    }
    /** @param list<string> $allowed
     * @phpstan-assert \stdClass $row */
    private static function check(#[\SensitiveParameter] mixed $row, array $allowed): void
    {
        if (!$row instanceof \stdClass || in_array(null, get_object_vars($row), true) || array_diff(array_keys(get_object_vars($row)), $allowed) !== []) {
            throw new \InvalidArgumentException('Unknown or invalid development provider option');
        }
    }
    private static function number(#[\SensitiveParameter] \stdClass $row, string $field, int $default, int $min, int $max): int
    {
        $value = $row->$field ?? $default;
        if (!is_int($value) || $value < $min || $value > $max) {
            throw new \InvalidArgumentException('Invalid number');
        }
        return $value;
    }
    private static function required(#[\SensitiveParameter] \stdClass $row, string $field): string
    {
        return self::optional($row, $field) ?? throw new \InvalidArgumentException('Missing field');
    }
    private static function optional(#[\SensitiveParameter] \stdClass $row, string $field): ?string
    {
        $value = $row->$field ?? null;
        if ($value !== null && (!is_string($value) || $value === '')) {
            throw new \InvalidArgumentException('Expected a nonempty string');
        }
        return $value;
    }
    /** @return list<mixed> */
    private static function rows(#[\SensitiveParameter] mixed $value): array
    {
        if (!is_array($value) || !array_is_list($value)) {
            throw new \InvalidArgumentException('Expected a list');
        }
        return $value;
    }
    /** @return list<string> */
    private static function strings(#[\SensitiveParameter] mixed $value): array
    {
        $result = [];
        foreach (self::rows($value) as $item) {
            if (!is_string($item) || $item === '') {
                throw new \InvalidArgumentException('Expected a nonempty string');
            }
            $result[] = $item;
        }
        return $result;
    }
}

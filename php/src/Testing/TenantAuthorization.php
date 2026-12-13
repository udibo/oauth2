<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Psr\Http\Message\{ServerRequestInterface as Request, ResponseInterface as Response};
use Udibo\OAuth2\{BasicAuth,ClientRegistration,ErrorCode,OAuth2Error,Scope,Secret,Text,Token,TokenTypeHint,User};

/** @internal Part of the in-memory application fixture. */
trait TenantAuthorization
{
    use TenantChecks;
    /** @var array{user:string,org:?string,agent:?string,ip:?string}|null */
    private ?array $chosen = null;
    /** @var array<string,array{user:string,org:?string,session:?string}> */
    private array $signed = [];
    /** @var array<string,Secret> */
    private array $attached = [];
    /** @var array<string,array{user:string,secret:Secret,createdAt:string,lastActiveAt:string,ipAddress:?string,userAgent:?string}> */
    private array $sessions = [];

    /** Choose the user for subsequent authorization requests, or clear the selection. */
    public function signInAs(?string $userId, ?string $organizationId = null, ?string $userAgent = null, ?string $ipAddress = null): void
    {
        $this->chosen = $userId === null ? null : ['user' => $userId,'org' => $organizationId,'agent' => $userAgent,'ip' => $ipAddress];
    }

    /** Issue a test credential directly, without creating a browser session. */
    public function issueAccessToken(string $clientId, string $userId, ?string $organizationId = null, ?Scope $scope = null): Secret
    {
        $client = $this->clients->get($clientId) ?? throw new \InvalidArgumentException('Unknown application');
        $user = $this->directory->get($userId) ?? throw new \InvalidArgumentException('Unknown user');
        $expiry = $this->clock->now()->modify('+1 hour');
        $scope ??= new Scope('openid');
        $org = $organizationId ?? $this->sole($userId);
        $access = $this->mint($client, $user, $expiry, $scope, $org);
        $this->tokens->save(new Token($access, $client, $user, $expiry, $scope));
        $this->signed[$this->digest($access->expose())] = ['user' => $userId,'org' => $org,'session' => null];
        return $access;
    }

    private function mint(ClientRegistration $client, ?User $user, \DateTimeImmutable $expiry, ?Scope $scope, ?string $org): Secret
    {
        if ($client->accessTokenFormat !== \Udibo\OAuth2\AccessTokenFormat::Jwt) {
            return new Secret(bin2hex($this->random->getBytes(32)));
        }
        $claims = ['iss' => $this->issuer,'aud' => $this->apps[$client->id]['audience'],'client_id' => $client->id,'sub' => $user?->id() ?? $client->id,'iat' => $this->clock->now()->getTimestamp(),'exp' => $expiry->getTimestamp(),'jti' => $this->id()];
        if ($scope !== null) {
            $claims['scope'] = (string) $scope;
        }
        if ($user !== null) {
            $claims += ['username' => $user->username()] + (array) $this->claims($user->id(), $org);
        }
        return $this->keys->sign((object) $claims, 'at+jwt', $client->accessTokenSignedResponseAlg?->value);
    }

    private function sole(string $user): ?string
    {
        $ids = [];
        foreach ($this->orgs as $org) {
            if (isset($this->members[$org['id']][$user])) {
                $ids[] = $org['id'];
            }
        }
        return count($ids) === 1 ? $ids[0] : null;
    }

    private function profile(string $user): \stdClass
    {
        $p = $this->users[$user];
        $data = ['preferred_username' => $p['username'], 'name' => $p['name']];
        if ($p['email'] !== null) {
            $data += ['email' => $p['email'],'email_verified' => $p['emailVerified']];
        }
        if (($this->chosen['user'] ?? null) === $user) {
            $org = $this->chosen['org'];
            if ($org !== null && isset($this->members[$org][$user])) {
                $data += ['org_id' => $org,'org_slug' => $this->orgs[$org]['slug'],'org_roles' => $this->members[$org][$user]['roles']];
            }
        }
        return (object) array_filter($data, static fn(mixed $value): bool => $value !== null);
    }

    /** @return array<array-key,string> */
    private static function fields(#[\SensitiveParameter]string $raw): array
    {
        $out = [];
        foreach (Text::form($raw) as [$name,$value]) {
            $out[$name] ??= $value;
        }
        return $out;
    }

    private function authorize(#[\SensitiveParameter]Request $request): Response
    {
        $chosen = $this->chosen;
        if ($chosen === null || !isset($this->users[$chosen['user']])) {
            return $this->server->handle($request);
        }
        $user = $chosen['user'];
        $query = self::fields($request->getUri()->getQuery());
        $org = $chosen['org'] ?? $this->sole($user);
        if (isset($query['organization']) && $query['organization'] !== '') {
            $wanted = $query['organization'];
            $org = null;
            foreach ($this->orgs as $row) {
                if ($row['id'] === $wanted || $row['slug'] === $wanted) {
                    $org = $row['id'];
                    break;
                }
            }
            if ($org === null || !isset($this->members[$org][$user])) {
                return $this->server->handle($request->withAttribute(self::class, false));
            }
        }
        $response = $this->server->handle($request->withoutAttribute(self::class));
        $code = self::fields((string) parse_url($response->getHeaderLine('Location'), PHP_URL_QUERY))['code'] ?? null;
        if ($code === null) {
            return $response;
        }
        $id = null;
        foreach (explode(';', $request->getHeaderLine('Cookie')) as $cookie) {
            [$key,$value] = array_pad(explode('=', trim($cookie), 2), 2, '');
            if ($key !== 'fake_tenant_session') {
                continue;
            }
            foreach ($this->sessions as $sid => $session) {
                if ($session['user'] === $user && $session['secret']->matches($value)) {
                    $id = $sid;
                    break 2;
                }
            }
        }
        if ($id === null) {
            $id = $this->id();
            $secret = new Secret($this->id());
            $this->sessions[$id] = ['user' => $user,'secret' => $secret,'createdAt' => $this->now(),'lastActiveAt' => $this->now(),'ipAddress' => $chosen['ip'],'userAgent' => $chosen['agent']];
            $response = $response->withAddedHeader('Set-Cookie', 'fake_tenant_session=' . $secret->expose() . '; Path=/; HttpOnly; SameSite=Lax' . (str_starts_with($this->issuer, 'https://') ? '; Secure' : ''));
        }
        $this->sessions[$id]['lastActiveAt'] = $this->now();
        $this->signed[$this->digest($code)] = ['user' => $user,'org' => $org,'session' => $id];
        return $response;
    }

    private function endSession(string $session, bool $end = true): void
    {
        if ($end) {
            unset($this->sessions[$session]);
        }
        foreach ($this->attached as $key => $access) {
            if ($this->signed[$key]['session'] === $session) {
                $this->tokens->revoke($access->expose(), TokenTypeHint::AccessToken);
                unset($this->attached[$key]);
            }
        }
    }

    private function oauth(#[\SensitiveParameter]Request $request, string $path): Response
    {
        if ($path === '/api/oauth2/authorize') {
            return $this->authorize($request);
        }
        if ($path === '/api/oauth2/userinfo') {
            try {
                if ($this->resource->authenticate($request)->token->user === null) {
                    throw new OAuth2Error(ErrorCode::AccessDenied);
                }
            } catch (OAuth2Error $e) {
                return $this->resource->refuse($e);
            }
        }
        if (!in_array($path, ['/api/oauth2/token','/api/oauth2/revoke'], true)) {
            return $this->server->handle($request);
        }
        $body = (string) $request->getBody();
        $request = $request->withBody($this->factory->createStream($body));
        $form = self::fields($body);
        $grant = $form['grant_type'] ?? '';
        if (($form['organization_id'] ?? '') !== '' && $grant !== 'refresh_token') {
            return $this->refused('invalid_request', 400, 'organization_id is only accepted on the refresh_token grant');
        }
        if ($grant === 'client_credentials') {
            $basic = BasicAuth::parse($request->getHeaderLine('Authorization'));
            $app = $this->apps[$basic->clientId ?? $form['client_id'] ?? ''] ?? null;
            if (!($app['confidential'] ?? false)) {
                return $this->refused('invalid_client', 401);
            }
            $client = $this->clients->getAuthenticated($basic->clientId ?? $form['client_id'] ?? '', $basic?->secret->expose() ?? $form['client_secret'] ?? null);
            if ($client === null) {
                return $this->refused('invalid_client', 401);
            }
            if (!$client->allows(\Udibo\OAuth2\GrantType::ClientCredentials)) {
                return $this->refused('unauthorized_client', 400);
            }
            $allowed = array_intersect($app['scopes'], ['identity:organizations:read','identity:organizations:write']);
            if (isset($form['scope']) && array_diff(explode(' ', $form['scope']), $allowed) !== []) {
                return $this->refused('invalid_scope', 400);
            }
        }
        $parent = $this->digest($form['code'] ?? $form['refresh_token'] ?? $form['token'] ?? '');
        $signIn = $this->signed[$parent] ?? null;
        $request = $request->withAttribute(self::class, $signIn['org'] ?? null);
        $response = $this->server->handle($request);
        if ($signIn !== null && $path === '/api/oauth2/token' && $response->getStatusCode() === 200) {
            $issued = json_decode((string) $response->getBody());
            if ($issued instanceof \stdClass && is_string($issued->access_token ?? null)) {
                $key = $this->digest($issued->access_token);
                $this->signed[$key] = $signIn;
                if (is_string($issued->refresh_token ?? null)) {
                    $this->signed[$this->digest($issued->refresh_token)] = $signIn;
                }
                $id = $signIn['session'];
                if ($id !== null && isset($this->sessions[$id])) {
                    $this->sessions[$id]['lastActiveAt'] = $this->now();
                    $client = $this->tokens->getToken($issued->access_token)?->client->registration()->id;
                    if ($client !== null && !$this->apps[$client]['third']) {
                        if ($grant === 'authorization_code') {
                            $this->endSession($id, false);
                        }
                        $this->attached[$key] = new Secret($issued->access_token);
                    }
                }
            }
            $response->getBody()->rewind();
        } elseif ($signIn !== null && $signIn['session'] !== null) {
            foreach ($this->attached as $key => $access) {
                if ($this->signed[$key] === $signIn && $this->tokens->getToken($access->expose()) === null) {
                    $this->endSession($signIn['session']);
                    break;
                }
            }
        }
        return $response;
    }

    private function refused(string $error, int $status, ?string $detail = null): Response
    {
        return $this->json(array_filter(['error' => $error,'error_description' => $detail], static fn(?string $value): bool => $value !== null), $status)->withHeader('Content-Type', 'application/json')->withHeader('Cache-Control', 'no-store')->withHeader('Pragma', 'no-cache');
    }
}

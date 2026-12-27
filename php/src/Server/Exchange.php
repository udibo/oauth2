<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Psr\Http\Message\ServerRequestInterface;
use Udibo\OAuth2\{Absent,ActorClaim,DeviceAuthorization,AccessTokenExtensions,AccessTokenRequest,AuthorizationCode,AuthenticationContext,ClientInterface,ErrorCode,Expiry,GrantType,OAuth2Error,Pkce,RedirectUri,RefreshToken,RefreshTokenRequest,Scope,ScopeDecision,Secret,Token,TokenConfirmation,TokenTypeHint,UserInterface};
use Udibo\OAuth2\Store\{DeviceCodeTokenStoreInterface,AuthorizationCodeTokenStoreInterface,Claimed,Refused,RefreshTokenStoreInterface};

/**
 * @internal Request-local flow state. No credentials are retained in the dispatcher.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
final readonly class Exchange
{
    /** @param ServerServices<TClient,TUser> $s */
    public function __construct(private ServerServices $s, #[\SensitiveParameter] private ServerRequestInterface $request, private int $limit, private ?\Psr\Log\LoggerInterface $logger) {}

    private function observe(\Closure $observer): void
    {
        try {
            $observer();
        } catch (\Throwable $failure) {
            try {
                $this->logger?->error('OAuth observer failed', ['cause' => $failure::class]);
            } catch (\Throwable) {
                // A logging failure cannot change a transaction's outcome.
            }
        }
    }

    /** @return array<string,mixed> */
    public function metadata(bool $openid): array
    {
        $s = $this->s;
        if ($openid && $s->keys === null) {
            throw new OAuth2Error(ErrorCode::NotFound);
        }
        $urls = $s->endpoints;
        $data = ['issuer' => $s->issuer,'authorization_endpoint' => $urls['/authorize'],'token_endpoint' => $urls['/token'],
            'revocation_endpoint' => $urls['/revoke'],'introspection_endpoint' => $urls['/introspect'],
            'grant_types_supported' => $s->grants(),'token_endpoint_auth_methods_supported' => ['client_secret_basic','client_secret_post','none'],
            'response_types_supported' => $s->authorizationCode === null ? [] : ['code']];
        if ($s->advertiseDeviceAuthorization) {
            $data['device_authorization_endpoint'] = $urls[Endpoint::DeviceAuthorization->value];
        }
        if ($s->authorizationCode !== null) {
            $data += ['authorization_response_iss_parameter_supported' => true,'code_challenge_methods_supported' => ['S256'],
                'prompt_values_supported' => $s->promptValuesSupported,'request_parameter_supported' => false,'request_uri_parameter_supported' => false];
        }
        if ($s->scopes !== null) {
            $data['scopes_supported'] = $s->scopes->tokens;
        }
        if ($s->claimsSupported !== null) {
            $data['claims_supported'] = $s->claimsSupported;
        }
        if ($s->keys !== null && $s->authorizationCode !== null && $s->acrValuesSupported !== []) {
            $data['acr_values_supported'] = $s->acrValuesSupported;
        }
        if ($s->dpop !== null) {
            $data['dpop_signing_alg_values_supported'] = ['ES256'];
        }
        if ($s->keys !== null) {
            $data += ['jwks_uri' => $urls['/jwks'],'userinfo_endpoint' => $urls['/userinfo'],
                'id_token_signing_alg_values_supported' => $s->keys->algorithms(),'subject_types_supported' => ['public']];
        }
        if ($s->keys !== null && $s->endSession !== null) {
            $data['end_session_endpoint'] = $urls['/end_session'];
        }
        foreach ($data as $field => $value) {
            if ($field !== 'response_types_supported' && $value === []) {
                unset($data[$field]);
            }
        }
        return $data;
    }

    /** @template V
     * @param \Closure():V $action
     * @return V|null
     */
    public static function lookup(#[\SensitiveParameter] \Closure $action): mixed
    {
        try {
            return $action();
        } catch (\Throwable $error) {
            if ($error instanceof OAuth2Error && !$error->upstream && $error->status < 500) {
                return null;
            }
            throw new OAuth2Error(ErrorCode::ServerError, previous: $error);
        }
    }

    /**
     * @param array<array-key,string> $fields
     * @return array{TClient,bool}
     */
    private function authenticate(#[\SensitiveParameter] array $fields): array
    {
        $result = AuthenticatedClient::fromFields($this->request, $fields, $this->s->clients);
        return [$result->client, $result->method !== \Udibo\OAuth2\Client\ClientAuthentication::None];
    }

    /** @return array<array-key,mixed> */
    public function inspect(bool $revoke): array
    {
        $fields = Parameters::read($this->request, $this->limit);
        [$client,$confidential] = $this->authenticate($fields);
        if (!$confidential && !$revoke) {
            throw new OAuth2Error(ErrorCode::InvalidClient);
        }
        $raw = Parameters::required($fields, 'token');
        $inactive = ['active' => false];
        if ($raw === Secret::PLACEHOLDER) {
            return $inactive;
        }
        return self::lookup(function () use ($raw, $revoke, $client, $inactive): ?array {
            $s = $this->s;
            $access = $s->tokens->getToken($raw);
            $pair = $access === null ? $s->tokens->getRefreshToken($raw) : null;
            if ($revoke && $access === null && $pair === null) {
                $old = $s->tokens->getRevokedRefreshToken($raw);
                if ($old?->rotatedAt !== null && $old->familyId !== null && $old->token->client->registration()->id === $client->registration()->id) {
                    $revoked = $s->tokens->revokeFamily($old->familyId);
                    $notify = $s->refreshToken?->onRotatedOutRevocation;
                    if ($notify !== null) {
                        $this->observe(static fn() => $notify($old, $revoked));
                    }
                }
                return [];
            }
            $token = $access ?? $pair?->token;
            if ($token === null) {
                return null;
            }
            if ($revoke) {
                if ($token->client->registration()->id === $client->registration()->id) {
                    if ($pair?->familyId !== null) {
                        $s->tokens->revokeFamily($pair->familyId);
                    } else {
                        $s->tokens->revoke($raw, $pair === null ? TokenTypeHint::AccessToken : TokenTypeHint::RefreshToken);
                    }
                }
                return [];
            }
            if ($pair?->refreshScope !== null) {
                $token = new Token(
                    $token->accessToken,
                    $token->client,
                    $token->user,
                    $token->accessTokenExpiresAt,
                    $pair->refreshScope,
                    $token->resource,
                    $token->claims,
                    $token->code,
                    $token->codeVerifierHash,
                    $token->nonce,
                    $token->authenticationContext,
                    $token->actor,
                    $token->exchangedFrom,
                    $token->confirmation,
                );
            }
            $expiry = $pair === null ? $token->accessTokenExpiresAt : $pair->refreshTokenExpiresAt;
            if (Expiry::stored($expiry, $s->clock->now()) || ($s->canIntrospect !== null && ($s->canIntrospect)($client, $token) !== true)) {
                return $inactive;
            }
            $type = $pair !== null ? null : ($token->confirmation === null ? 'Bearer' : 'DPoP');
            $out = ['active' => true,'iss' => $s->issuer,'client_id' => $token->client->registration()->id,'token_type' => $type,
                'scope' => (string) $token->scope,'sub' => $token->user?->id(),'username' => $token->user?->username(),
                'exp' => $expiry?->getTimestamp(),'cnf' => $token->confirmation,'aud' => $token->resource,'act' => JwtTokenGenerator::actor($token->actor)];
            if ($s->introspectionClaims !== null) {
                $out += (array) ($s->introspectionClaims)($token);
            }
            return array_filter($out, static fn(mixed $field): bool => $field !== null && $field !== '');
        }) ?? $inactive;
    }

    private function scope(?string $raw): ?Scope
    {
        if ($raw === null || $raw === '') {
            return null;
        }
        try {
            $scope = new Scope($raw);
        } catch (\InvalidArgumentException) {
            throw new OAuth2Error(ErrorCode::InvalidScope);
        }
        if ($this->s->scopes !== null && !$this->s->scopes->contains($scope)) {
            throw new OAuth2Error(ErrorCode::InvalidScope);
        }
        return $scope;
    }

    /**
     * @param TClient $client
     * @param TUser|null $user
     */
    private function accepted(ClientInterface $client, ?UserInterface $user, ?Scope $requested): ?Scope
    {
        $choice = $this->s->policy->acceptedScope($client, $user, $requested);
        if ($choice === ScopeDecision::Reject) {
            throw new OAuth2Error(ErrorCode::InvalidScope);
        }
        return $choice instanceof Scope ? $choice : $requested;
    }

    public function logout(): ?string
    {
        $end = $this->s->endSession ?? throw new OAuth2Error(ErrorCode::NotFound);
        $keys = $this->s->keys ?? throw new OAuth2Error(ErrorCode::NotFound);
        $fields = Parameters::read($this->request, $this->limit, true);
        $id = $fields['client_id'] ?? null;
        $subject = null;
        if (isset($fields['id_token_hint'])) {
            $claims = $keys->logoutHint($fields['id_token_hint'], $this->s->clock, $this->s->issuer);
            if ($claims === null || ($id !== null && $id !== $claims[0])) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            [$id,$subject] = $claims;
        }
        $redirect = $fields['post_logout_redirect_uri'] ?? null;
        if ($redirect !== null) {
            $client = $id === null ? null : self::lookup(fn() => $this->s->clients->get($id));
            if ($client === null || !in_array($redirect, $client->registration()->postLogoutRedirectUris, true) || str_contains($redirect, '#')) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            if (isset($fields['state'])) {
                $redirect .= (str_contains($redirect, '?') ? '&' : '?') . 'state=' . rawurlencode($fields['state']);
            }
        }
        $end($this->request, $subject);
        return $redirect;
    }

    private function resource(?string $raw): ?string
    {
        if ($raw === null || !$this->s->resourceIndicatorsEnabled()) {
            return null;
        }
        return \Udibo\OAuth2\ResourceIndicator::valid($raw) ? $raw : throw new OAuth2Error(ErrorCode::InvalidTarget);
    }

    /** @return list<string> */
    private static function words(string $field): array
    {
        return array_values(array_unique(array_diff(explode(' ', $field), [''])));
    }

    /**
     * Check the request before sign-in and the approved scope before saving.
     * @param ServerServices<TClient,TUser> $services
     */
    public static function checkNonceGrant(ServerServices $services, string $clientId, ?Scope $scope, ?string $nonce): void
    {
        if ($services->keys === null || $nonce === null || $nonce === '' || $scope?->contains(new Scope('openid')) !== true) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        }
        // Only a definite refusal without a secret identifies a confidential registration.
        try {
            $public = $services->clients->getAuthenticated($clientId);
        } catch (\Throwable $failure) {
            throw new OAuth2Error(ErrorCode::ServerError, previous: $failure);
        }
        if ($public !== null) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        }
    }

    public function authorize(): string
    {
        [$fields,$targets] = Parameters::form($this->request, $this->limit, true, false, collectResources: true, bindCode: $this->s->dpop !== null);
        $id = Parameters::required($fields, 'client_id');
        $s = $this->s;
        $client = self::lookup(fn() => $s->clients->get($id)) ?? throw new OAuth2Error(ErrorCode::InvalidClient);
        $registration = $client->registration();
        if ($s->authorizationCode === null || !$registration->allows(GrantType::AuthorizationCode)) {
            throw new OAuth2Error(ErrorCode::UnauthorizedClient);
        }
        $redirect = $fields['redirect_uri'] ?? (count($registration->redirectUris) === 1 ? $registration->redirectUris[0] : '');
        if ($redirect === '' || RedirectUri::match($registration->redirectUris, $redirect, $s->isPublicSuffix) === null) {
            throw new OAuth2Error(ErrorCode::UnauthorizedClient, 'redirect_uri not authorized');
        }
        $reply = ['iss' => $s->issuer];
        if (isset($fields['state'])) {
            $reply['state'] = $fields['state'];
        }
        try {
            if (isset($fields['request']) || isset($fields['request_uri'])) {
                throw new OAuth2Error(isset($fields['request']) ? ErrorCode::RequestNotSupported : ErrorCode::RequestUriNotSupported);
            }
            Parameters::required($fields, 'state');
            if (Parameters::required($fields, 'response_type') !== 'code') {
                throw new OAuth2Error(ErrorCode::UnsupportedResponseType);
            }
            $requested = $this->scope($fields['scope'] ?? null);
            $challenge = $fields['code_challenge'] ?? null;
            $method = $fields['code_challenge_method'] ?? ($challenge === null ? null : 'S256');
            if ($challenge === null ? ($method !== null || $s->authorizationCode->requirePkce) : ($method !== 'S256' || !Pkce::valid($challenge))) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            if ($challenge === null) {
                self::checkNonceGrant($s, $id, $requested, $fields['nonce'] ?? null);
            }
            $dpopJkt = $s->dpop === null ? null : ($fields['dpop_jkt'] ?? null);
            Parameters::checkDpopJkt($dpopJkt);
            if ($s->resourceIndicatorsEnabled() && count($targets) > 1) {
                throw new OAuth2Error(ErrorCode::InvalidTarget);
            }
            $resource = $this->resource($targets[0][1] ?? null);
            $grant = $s->authorizationCode;
            $prompt = self::words($fields['prompt'] ?? '');
            if (array_diff($prompt, $s->promptValuesSupported) !== [] || (in_array('none', $prompt, true) && count($prompt) > 1)) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            $age = ($fields['max_age'] ?? '') === '' ? null : $fields['max_age'];
            if ($age !== null && (preg_match('/^[0-9]+$/D', $age) !== 1 || (int) $age > 9007199254740991)) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            $input = new AuthenticationRequest($prompt, $age === null ? null : (int) $age, self::words($fields['acr_values'] ?? ''), $client, $requested, $redirect, $resource);
            $request = $this->request->withAttribute(AuthenticationRequest::class, $input);
            $user = ($grant->user)($request, $client) ?? throw new OAuth2Error(ErrorCode::LoginRequired);
            $outcome = $grant->authentication === null ? null : ($grant->authentication)($request, $user);
            $context = $outcome instanceof AuthenticationOutcome ? $outcome->context : $outcome;
            $event = $outcome instanceof AuthenticationOutcome ? $outcome : new AuthenticationOutcome($context);
            if (!$input->satisfiedBy($event, $s->clock->now())) {
                throw new OAuth2Error(ErrorCode::LoginRequired);
            }
            try {
                $actor = $grant->actor === null ? null : ($grant->actor)($request, $client, $user);
            } catch (\Throwable) {
                $reply['error'] = ErrorCode::ServerError->value;
                return $redirect . (str_contains($redirect, '?') ? '&' : '?') . http_build_query($reply, '', '&', PHP_QUERY_RFC3986);
            }
            if ($actor !== null) {
                $request = $request->withAttribute(
                    AuthenticationRequest::class,
                    new AuthenticationRequest($prompt, $input->maxAge, $input->acrValues, $client, $requested, $redirect, $resource, $actor),
                );
            }
            $scope = $this->accepted($client, $user, $requested);
            if (($grant->approve)($request, $client, $user, $scope) !== true) {
                throw new OAuth2Error(ErrorCode::AccessDenied);
            }
            $stored = $s->generateAuthorizationCode(
                $client,
                $user,
                $scope,
                $fields['redirect_uri'] ?? null,
                $challenge,
                $method,
                $fields['nonce'] ?? null,
                $context,
                $resource,
                $actor,
                $dpopJkt,
            );
            $reply['code'] = $stored->code->expose();
        } catch (OAuth2Error $error) {
            if ($error->upstream) {
                throw $error;
            }
            $reply['error'] = $error->error->value;
            $reply['error_description'] = $error->detail;
        }
        return $redirect . (str_contains($redirect, '?') ? '&' : '?') . http_build_query($reply, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * @param TClient $client
     * @param array<array-key,string> $fields
     * @return array<string,mixed>
     */
    private function delegate(ClientInterface $client, #[\SensitiveParameter] array $fields, ?TokenConfirmation $binding, bool $confidential): array
    {
        $s = $this->s;
        $grant = $s->tokenExchange ?? throw new OAuth2Error(ErrorCode::UnsupportedGrantType);
        if (!$confidential && ($grant->allowPublicClient === null || ($grant->allowPublicClient)($client) !== true)) {
            throw new OAuth2Error(ErrorCode::InvalidClient);
        }
        $actor = null;
        $failure = ErrorCode::ServerError;
        try {
            $type = 'urn:ietf:params:oauth:token-type:access_token';
            $raw = Parameters::required($fields, 'subject_token');
            if (($fields['subject_token_type'] ?? null) !== $type || ($fields['requested_token_type'] ?? $type) !== $type
                || isset($fields['actor_token']) !== isset($fields['actor_token_type']) || ($fields['actor_token_type'] ?? $type) !== $type) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            $target = $fields['resource'] ?? $fields['audience'] ?? null;
            if ($target !== null && (($fields['audience'] ?? $target) !== $target || !$s->resourceIndicatorsEnabled())) {
                throw new OAuth2Error(ErrorCode::InvalidTarget);
            }
            $subject = $this->active($raw, $binding);
            $user = $subject->user ?? throw new OAuth2Error(ErrorCode::InvalidRequest);
            $id = $client->registration()->id;
            $other = null;
            if (isset($fields['actor_token'])) {
                $other = $this->active(Parameters::required($fields, 'actor_token'), $binding);
                if ($other->client->registration()->id !== $id || $other->actor !== null || $other->exchangedFrom !== null) {
                    throw new OAuth2Error(ErrorCode::InvalidRequest);
                }
            }
            $actor = new ActorClaim($other?->user?->id() ?? $id, $id, $subject->actor);
            $depth = 0;
            for ($link = $actor;$link !== null;$link = $link->act) {
                if (++$depth > $grant->maxActorDepth) {
                    throw new OAuth2Error(ErrorCode::InvalidRequest);
                }
            }
            $scope = $this->scope($fields['scope'] ?? null) ?? $subject->scope;
            $this->within($scope, $subject, $other);
            $scope = $this->accepted($client, $user, $scope);
            $this->within($scope, $subject, $other);
            $resource = $this->resource($target) ?? $subject->resource;
            if ($s->resourceIndicatorsEnabled()) {
                $s->checkResource($client, $user, $resource, $scope, GrantType::TokenExchange);
            }
            $this->checkDelegation($subject, $actor, $grant->allowMissingSubjectExpiryForIssuer);
            if ($grant->mayAct !== null && ($grant->mayAct)($client, $subject, $actor, $scope, $resource, $other) !== true) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            $issuedActor = $grant->impersonate !== null && ($grant->impersonate)($client, $subject, $actor, $scope, $resource, $other) === true ? $subject->actor : $actor;
            $expiry = $s->policy->accessTokenExpiresAt($client, $user, $scope);
            foreach ([$subject->accessTokenExpiresAt,$other?->accessTokenExpiresAt] as $cap) {
                if ($cap !== null && ($expiry === null || $cap < $expiry)) {
                    $expiry = $cap;
                }
            }
            $access = $s->generator->generateAccessToken(new AccessTokenRequest($client, $user, $scope, $subject->authenticationContext, $expiry, $resource, new AccessTokenExtensions($issuedActor, $binding)));
            if ($access->expose() === '') {
                throw new OAuth2Error(ErrorCode::ServerError);
            }
            $parent = hash('sha256', $raw);
            $token = new Token($access, $client, $user, $expiry, $scope, $resource, authenticationContext: $subject->authenticationContext, actor: $issuedActor, exchangedFrom: $parent, confirmation: $binding);
            $this->response($token, false);
            $saved = $s->tokens->save($token);
            $read = $s->tokens->getToken($saved->accessToken->expose()) ?? throw new OAuth2Error(ErrorCode::InvalidGrant);
            foreach ([$saved,$read] as $stored) {
                if (!self::sameActor($issuedActor, $stored->actor) || $stored->resource !== $resource || $stored->confirmation?->jkt !== $binding?->jkt
                    || $stored->exchangedFrom !== $parent || $stored->client->registration()->id !== $id || $stored->user?->id() !== $user->id()
                    || $stored->scope?->tokens !== $scope?->tokens || ($expiry !== null && ($stored->accessTokenExpiresAt === null || $stored->accessTokenExpiresAt > $expiry))) {
                    $s->tokens->revoke($saved->accessToken->expose(), TokenTypeHint::AccessToken);
                    throw new OAuth2Error(ErrorCode::ServerError);
                }
            }
            $body = $this->response($saved, false);
            $actor = $issuedActor;
            $failure = null;
            return $body + ['issued_token_type' => $type];
        } catch (OAuth2Error $error) {
            $failure = $error->error;
            throw $error;
        } finally {
            if ($grant->onExchange !== null) {
                $notify = $grant->onExchange;
                $this->observe(static fn() => $notify($client, $actor, $failure));
            }
        }
    }

    /** @return Token<TClient,TUser> */
    private function active(#[\SensitiveParameter] string $raw, ?TokenConfirmation $binding): Token
    {
        $token = $raw === Secret::PLACEHOLDER ? null : self::lookup(fn() => $this->s->tokens->getToken($raw));
        if ($token === null || !$token->accessToken->matches($raw) || Expiry::stored($token->accessTokenExpiresAt, $this->s->clock->now())
            || ($token->confirmation !== null && $token->confirmation->jkt !== $binding?->jkt)) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        }
        return $token;
    }

    /**
     * @param Token<TClient,TUser> $subject
     * @param Token<TClient,TUser>|null $other
     */
    private function within(?Scope $scope, #[\SensitiveParameter] Token $subject, #[\SensitiveParameter] ?Token $other): void
    {
        if ($scope !== null && (!$scope->satisfiedBy($subject->scope) || ($other !== null && !$scope->satisfiedBy($other->scope)))) {
            throw new OAuth2Error(ErrorCode::InvalidScope);
        }
    }

    /** @param Token<TClient,TUser> $subject */
    private function checkDelegation(#[\SensitiveParameter] Token $subject, ActorClaim $actor, ?string $issuer): void
    {
        if (substr_count($subject->accessToken->expose(), '.') === 2) {
            $claims = null;
            $keys = $this->s->keys ?? throw new OAuth2Error(ErrorCode::ServerError);
            foreach ($keys->publicKeys() as $key) {
                if (is_string($key->alg ?? null)) {
                    $claims = (new \Udibo\OAuth2\Crypto\VerificationKey($key, $key->alg))->verify($subject->accessToken, $this->s->clock);
                    if ($claims !== null) {
                        break;
                    }
                }
            }
            if ($claims === null) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            $exp = property_exists($claims, 'exp') ? $claims->exp : Absent::Value;
            $required = $issuer === null || ($claims->iss ?? null) !== $issuer;
            if (Expiry::jwt($exp, $this->s->clock->now()->getTimestamp(), required: $required)) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            $this->checkActor($claims, $actor);
        }
        $this->checkActor($subject->claims, $actor);
    }

    private function checkActor(?\stdClass $claims, ActorClaim $actor): void
    {
        if ($claims === null || !property_exists($claims, 'may_act')) {
            return;
        }
        if (!$claims->may_act instanceof \stdClass) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        }
        $expected = ['sub' => $actor->sub,'client_id' => $actor->clientId,'iss' => $this->s->issuer];
        foreach ((array) $claims->may_act as $name => $value) {
            if (!isset($expected[$name]) || $expected[$name] !== $value) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
        }
    }

    /** @param Token<TClient,TUser> $token */
    private static function basis(#[\SensitiveParameter] Token $token): string
    {
        $scopes = $token->scope->tokens ?? [];
        sort($scopes, SORT_STRING);
        $context = $token->authenticationContext;
        return json_encode([$token->client->registration()->id,$token->user?->id(),$scopes,$token->nonce,
            $context?->authTime?->getTimestamp(),$context?->acr,$context?->amr,JwtTokenGenerator::actor($token->actor)], JSON_THROW_ON_ERROR);
    }

    public static function sameActor(?\Udibo\OAuth2\ActorClaim $left, ?\Udibo\OAuth2\ActorClaim $right): bool
    {
        while ($left !== null && $right !== null && $left->sub === $right->sub && $left->clientId === $right->clientId) {
            $left = $left->act;
            $right = $right->act;
        }
        return $left === null && $right === null;
    }

    /** @return array<string,string|int> */
    public function device(): array
    {
        $devices = $this->s->devices ?? throw new OAuth2Error(ErrorCode::NotFound);
        $fields = Parameters::read($this->request, $this->limit);
        [$client] = $this->authenticate($fields);
        if (!$client->registration()->allows(GrantType::DeviceCode)) {
            throw new OAuth2Error(ErrorCode::UnauthorizedClient);
        }
        $scope = $this->accepted($client, null, $this->scope($fields['scope'] ?? null));
        $record = $devices->save(new DeviceAuthorization(
            $devices->generateDeviceCode($client, $scope),
            $devices->generateUserCode($client, $scope),
            $devices->expiresAt($client, $scope),
            $client,
            $devices->intervalSeconds(),
            $scope,
        ));
        return ['device_code' => $record->deviceCode->expose(),'user_code' => $record->userCode->expose(),
            'verification_uri' => $this->s->verificationUri ?? rtrim($this->s->issuer, '/') . '/device',
            'expires_in' => $record->expiresAt->getTimestamp() - $this->s->clock->now()->getTimestamp(),'interval' => $record->intervalSeconds];
    }

    /**
     * @param TClient $client
     * @return DeviceAuthorization<TClient,TUser>
     */
    private function poll(ClientInterface $client, #[\SensitiveParameter] string $raw): DeviceAuthorization
    {
        $devices = $this->s->devices ?? throw new OAuth2Error(ErrorCode::UnsupportedGrantType);
        $record = self::lookup(fn() => $devices->getByDeviceCode($raw));
        if ($record === null || !$record->deviceCode->matches($raw) || $record->client->registration()->id !== $client->registration()->id) {
            throw new OAuth2Error(ErrorCode::InvalidGrant);
        }
        $now = $this->s->clock->now();
        if ($record->expiresAt <= $now) {
            throw new OAuth2Error(ErrorCode::ExpiredToken);
        }
        $early = $record->lastPolled !== null && $now->getTimestamp() - $record->lastPolled->getTimestamp() < $record->intervalSeconds;
        $updated = $devices->updateLastPolled($record->key(), $record->intervalSeconds + ($early ? 5 : 0));
        if ($early) {
            throw new OAuth2Error(ErrorCode::SlowDown);
        }
        if ($updated->denied) {
            throw new OAuth2Error(ErrorCode::AccessDenied);
        }
        if (!$updated->authorized || $updated->user === null) {
            throw new OAuth2Error(ErrorCode::AuthorizationPending);
        }
        return $updated;
    }

    /**
     * @param TClient $client
     * @param DeviceAuthorization<TClient,TUser> $device
     */
    private function acceptedDevice(ClientInterface $client, #[\SensitiveParameter] DeviceAuthorization $device): ?Scope
    {
        $devices = $this->s->devices ?? throw new \LogicException('Missing device authorization service');
        try {
            $scope = $this->accepted($client, $device->user, $device->scope);
            if ($scope !== null && !$scope->satisfiedBy($device->scope)) {
                throw new OAuth2Error(ErrorCode::InvalidScope, 'accepted scope exceeds the approved scope');
            }
            return $scope;
        } catch (OAuth2Error $error) {
            if ($error->error === ErrorCode::InvalidScope) {
                $devices->revoke($device->key());
            }
            throw $error;
        }
    }

    /** @return array<string,mixed> */
    public function token(): array
    {
        [$fields,$pairs] = Parameters::form($this->request, $this->limit, false, true);
        $name = Parameters::required($fields, 'grant_type');
        $s = $this->s;
        if (!in_array($name, $s->grants(), true)) {
            throw new OAuth2Error(ErrorCode::UnsupportedGrantType);
        }
        $grant = GrantType::parse($name);
        $extension = $s->extensions[$name] ?? null;
        $singletons = match ($grant) {
            GrantType::AuthorizationCode => ['code','redirect_uri','code_verifier'],
            GrantType::RefreshToken => ['refresh_token'],
            GrantType::DeviceCode => ['device_code'],
            GrantType::Password => ['username','password'],
            GrantType::ClientCredentials => [],
            GrantType::TokenExchange => ['subject_token','subject_token_type','actor_token','actor_token_type','requested_token_type'],
            default => $extension?->singletonParameters() ?? [],
        };
        $seen = [];
        foreach ($pairs as [$key]) {
            if (isset($seen[$key])) {
                if (in_array($key, $singletons, true)) {
                    throw new OAuth2Error(ErrorCode::InvalidRequest);
                }
                if (($grant === GrantType::TokenExchange && in_array($key, ['audience','resource'], true))
                    || ($s->resourceIndicatorsEnabled() && $key === 'resource' && in_array($grant, [GrantType::AuthorizationCode,GrantType::RefreshToken,GrantType::ClientCredentials], true))) {
                    throw new OAuth2Error(ErrorCode::InvalidTarget);
                }
            }
            $seen[$key] = true;
        }
        [$client,$confidential] = $this->authenticate($fields);
        if (!$client->registration()->allows($grant) || ($grant === GrantType::ClientCredentials && !$confidential)) {
            throw new OAuth2Error(ErrorCode::UnauthorizedClient);
        }
        if (isset($fields['scope'])) {
            $this->scope($fields['scope']);
        }
        $binding = null;
        if ($s->dpop !== null && $this->request->hasHeader('DPoP')) {
            $raw = $this->request->getHeaderLine('DPoP');
            if ($raw === Secret::PLACEHOLDER) {
                throw new OAuth2Error(ErrorCode::InvalidDpopProof);
            }
            $binding = new TokenConfirmation($s->dpop->verify(new Secret($raw), 'POST', $s->endpoints[Endpoint::Token->value]));
            if ($s->nonce !== null) {
                $payload = json_decode(\Udibo\OAuth2\Crypto\Jwk::decode(explode('.', $raw)[1]), depth: 64, flags: JSON_THROW_ON_ERROR);
                if (!$payload instanceof \stdClass || !is_string($payload->nonce ?? null) || !$s->nonce->accepts($payload->nonce)) {
                    throw new OAuth2Error(ErrorCode::UseDpopNonce, headers: ['dpop-nonce' => $s->nonce->issue()]);
                }
            }
        }
        if ($client->registration()->dpopBoundAccessTokens && $binding === null) {
            throw new OAuth2Error(ErrorCode::InvalidDpopProof);
        }
        if ($grant === GrantType::TokenExchange) {
            return $this->delegate($client, $fields, $binding, $confidential);
        }
        $device = null;
        $authorization = null;
        $prior = null;
        $verifierHash = null;
        if ($grant === GrantType::DeviceCode) {
            $device = $this->poll($client, Parameters::required($fields, 'device_code'));
            $user = $device->user;
            $scope = $this->acceptedDevice($client, $device);
        } elseif ($grant === GrantType::Password) {
            $username = Parameters::required($fields, 'username');
            $password = Parameters::required($fields, 'password');
            if ($password === Secret::PLACEHOLDER) {
                throw new OAuth2Error(ErrorCode::InvalidGrant);
            }
            $user = self::lookup(fn() => $s->legacyPassword?->getAuthenticated($username, $password)) ?? throw new OAuth2Error(ErrorCode::InvalidGrant);
            $scope = $this->scope($fields['scope'] ?? null);
        } elseif ($grant === GrantType::AuthorizationCode) {
            $authorization = $this->redeem($client, $fields, $confidential, $binding);
            $user = $authorization->user;
            $scope = $authorization->scope;
            if (isset($fields['code_verifier'])) {
                $verifierHash = hash('sha256', $fields['code_verifier']);
            }
        } elseif ($grant === GrantType::RefreshToken) {
            $prior = $this->refresh($client, Parameters::required($fields, 'refresh_token'), $binding);
            if (!$s->resourceIndicatorsEnabled() && $prior->token->resource !== null) {
                throw new OAuth2Error(ErrorCode::InvalidTarget);
            }
            $user = $prior->token->user;
            $grantScope = $prior->refreshScope ?? $prior->token->scope;
            $requested = isset($fields['scope']) ? $this->scope($fields['scope']) : $grantScope;
            if ($requested !== null && !$requested->satisfiedBy($grantScope)) {
                throw new OAuth2Error(ErrorCode::InvalidScope);
            }
            $scope = $this->accepted($client, $user, $requested);
            if ($scope !== null && (!$scope->satisfiedBy($requested) || ($s->scopes !== null && !$s->scopes->contains($scope)))) {
                throw new OAuth2Error(ErrorCode::InvalidScope);
            }
        } else {
            $scope = $this->scope($fields['scope'] ?? null);
            $user = $extension !== null ? $extension->authorize($client, $pairs, $scope) : $s->clients->getUser($client);
        }
        if ($device === null && $authorization === null && $prior === null) {
            $scope = $this->accepted($client, $user, $scope);
        }
        $expiry = $s->policy->accessTokenExpiresAt($client, $user, $scope);
        $settings = $s->grantSettings($grant);
        $refreshScope = $prior === null ? $scope : $grantScope;
        $created = $prior->familyCreatedAt ?? $settings->clock->now();
        $rotate = $authorization?->actor === null && $user !== null && $settings->allowRefreshToken && $client->registration()->allows(GrantType::RefreshToken);
        $cap = $rotate ? $s->policy->refreshTokenFamilyExpiresAt($client, $user, $created, $refreshScope) : null;
        $expiry = RefreshTokenGrant::capAtFamilyExpiry($expiry, $cap);
        $auth = $authorization->authenticationContext ?? $prior?->token->authenticationContext;
        $actor = $authorization->actor ?? $prior?->token->actor;
        $resource = $authorization->resource ?? $prior?->token->resource;
        if ($grant === GrantType::ClientCredentials) {
            $resource = $this->resource($fields['resource'] ?? null);
            $s->checkResource($client, $user, $resource, $scope, GrantType::ClientCredentials);
        } elseif (($authorization !== null || $prior !== null) && isset($fields['resource']) && $s->resourceIndicatorsEnabled() && $resource !== $fields['resource']) {
            throw new OAuth2Error(ErrorCode::InvalidTarget);
        }
        $access = $s->generator->generateAccessToken(new AccessTokenRequest($client, $user, $scope, $auth, $expiry, $resource, AccessTokenExtensions::fromBinding($binding, $actor)));
        if ($access->expose() === '') {
            throw new OAuth2Error(ErrorCode::ServerError);
        }
        $token = new Token($access, $client, $user, $expiry, $scope, $resource, code: $authorization?->code, codeVerifierHash: $verifierHash, nonce: $authorization?->nonce, authenticationContext: $auth, actor: $actor, confirmation: $binding);
        $issued = $token;
        if ($rotate) {
            $refresh = $s->generator->generateRefreshToken(new RefreshTokenRequest($client, $user, $refreshScope));
            $until = $s->policy->refreshTokenExpiresAt($client, $user, $refreshScope);
            $until = RefreshTokenGrant::capAtFamilyExpiry($until, $cap);
            if ($refresh->expose() === '' || Expiry::stored($until, $s->clock->now())) {
                throw new OAuth2Error(ErrorCode::InvalidGrant);
            }
            $issued = new RefreshToken($token, $refresh, $until, $prior->familyId ?? hash('sha256', $refresh->expose()), $created, refreshScope: $scope !== null && $refreshScope?->equals($scope) === true ? null : $refreshScope);
        }
        $eligible = $device !== null || $authorization !== null || $prior !== null || $extension?->issuesIdToken() === true;
        $type = $extension?->issuedTokenType();
        $additional = $type === null ? [] : ['issued_token_type' => $type];
        json_encode($additional, JSON_THROW_ON_ERROR);
        $basis = self::basis($token);
        $body = $this->response($issued, $eligible, refresh: $prior !== null);
        $saved = $this->commit($issued, $authorization, $prior, $confidential, $device === null ? ($fields['code'] ?? '') : $fields['device_code'], $device);
        if (($authorization !== null || $prior !== null || $grant === GrantType::ClientCredentials) && ($resource !== null || $s->resourceIndicatorsEnabled())) {
            $this->assertStoredResource($saved, $resource, $grant !== GrantType::ClientCredentials);
        }
        if ($binding !== null) {
            $this->assertStoredBinding($saved, $binding, $authorization !== null || $prior !== null);
        }
        if ($actor !== null) {
            $persisted = $saved instanceof RefreshToken ? $saved->token : $saved;
            $kept = self::sameActor($actor, $persisted->actor);
            $stored = $kept ? $s->tokens->getToken($persisted->accessToken->expose()) : null;
            if (!$kept || !self::sameActor($actor, $stored?->actor)) {
                $s->tokens->revoke($persisted->accessToken->expose(), TokenTypeHint::AccessToken);
                if ($kept && $stored === null) {
                    $this->observe(fn() => $this->logger?->warning('A new token was gone when read back: it was revoked, as a replay does, or the token store lost it'));
                    throw new OAuth2Error(ErrorCode::InvalidGrant);
                }
                throw new OAuth2Error(ErrorCode::ServerError);
            }
        }
        $actual = $saved instanceof RefreshToken ? $saved->token : $saved;
        if ($authorization !== null && $authorization->challenge === null
            && ($actual->nonce !== $authorization->nonce || $actual->user === null || $actual->scope?->contains(new Scope('openid')) !== true)) {
            throw new OAuth2Error(ErrorCode::ServerError);
        }
        $reuse = self::basis($actual) === $basis;
        if ($saved === $issued && $reuse) {
            return $body + $additional;
        }
        return $additional + $this->response($saved, $eligible && !$reuse, $reuse && is_string($body['id_token'] ?? null) ? $body['id_token'] : null, $prior !== null);
    }

    /** @param Token<TClient,TUser>|RefreshToken<TClient,TUser> $issued */
    private function assertStoredBinding(#[\SensitiveParameter] Token|RefreshToken $issued, TokenConfirmation $binding, bool $replayable): void
    {
        $token = $issued instanceof RefreshToken ? $issued->token : $issued;
        $store = $this->s->tokens;
        $access = $token->accessToken->expose();
        $halves = [$token, $store->getToken($access)];
        if ($issued instanceof RefreshToken) {
            $halves[] = $store->getRefreshToken($issued->refreshToken->expose())?->token;
        }
        $changed = array_filter($halves, static fn(?Token $half): bool => $half !== null && $half->confirmation?->jkt !== $binding->jkt) !== [];
        if (!$changed && !in_array(null, $halves, true)) {
            return;
        }
        $this->observe(static fn() => $store->revoke($access, TokenTypeHint::AccessToken));
        if ($changed || !$replayable) {
            throw new OAuth2Error(ErrorCode::ServerError);
        }
        $this->observe(fn() => $this->logger?->warning('A new token was gone when read back: it was revoked, as a replay does, or the token store lost it'));
        throw new OAuth2Error(ErrorCode::InvalidGrant);
    }

    /** @param Token<TClient,TUser>|RefreshToken<TClient,TUser> $issued */
    private function assertStoredResource(#[\SensitiveParameter] Token|RefreshToken $issued, ?string $expected, bool $readBack): void
    {
        $token = $issued instanceof RefreshToken ? $issued->token : $issued;
        $store = $this->s->tokens;
        $access = $token->accessToken->expose();
        try {
            if ($token->resource !== $expected) {
                throw new OAuth2Error(ErrorCode::ServerError);
            }
            if (!$readBack || $expected === null) {
                return;
            }
            $stored = $store->getToken($access) ?? throw new OAuth2Error(ErrorCode::InvalidGrant);
            if ($stored->resource !== $expected) {
                throw new OAuth2Error(ErrorCode::ServerError);
            }
            if ($issued instanceof RefreshToken) {
                $refresh = $store->getRefreshToken($issued->refreshToken->expose()) ?? throw new OAuth2Error(ErrorCode::InvalidGrant);
                if ($refresh->token->resource !== $expected) {
                    throw new OAuth2Error(ErrorCode::ServerError);
                }
            }
        } catch (\Throwable $failure) {
            $this->observe(static fn() => $store->revoke($access, TokenTypeHint::AccessToken));
            throw $failure;
        }
    }

    /**
     * @param TClient $client
     * @param AuthorizationCodeTokenStoreInterface<TClient,TUser> $store
     */
    private function revokeCode(AuthorizationCodeTokenStoreInterface $store, #[\SensitiveParameter] string $raw, ClientInterface $client, #[\SensitiveParameter] ?string $verifierHash): void
    {
        $revoked = self::lookup(fn() => $store->revokeCode($raw, $client, $verifierHash));
        $observer = $this->s->authorizationCode?->onCodeReuse;
        if ($revoked === true && $observer !== null) {
            $event = new CodeReuseEvent(hash('sha256', $raw), $client);
            $this->observe(static fn() => $observer($event));
        }
    }

    /**
     * @param TClient $client
     * @param array<array-key,string> $fields
     * @return AuthorizationCode<TClient,TUser>
     */
    private function redeem(ClientInterface $client, #[\SensitiveParameter] array $fields, bool $confidential, ?TokenConfirmation $binding): AuthorizationCode
    {
        $raw = Parameters::required($fields, 'code');
        $codes = $this->s->authorizationCode->codes ?? throw new OAuth2Error(ErrorCode::UnsupportedGrantType);
        $store = $this->s->tokens;
        if ($raw === Secret::PLACEHOLDER || !$store instanceof AuthorizationCodeTokenStoreInterface) {
            throw new OAuth2Error(ErrorCode::InvalidGrant);
        }
        $record = self::lookup(fn() => $codes->get($raw));
        $verifier = $fields['code_verifier'] ?? null;
        if ($record === null) {
            if ($confidential || ($verifier !== null && Pkce::valid($verifier))) {
                $this->revokeCode($store, $raw, $client, $confidential ? null : hash('sha256', $verifier));
            }
            throw new OAuth2Error(ErrorCode::InvalidGrant);
        }
        if (!$record->code->matches($raw) || Expiry::stored($record->expiresAt, $this->s->clock->now())) {
            throw new OAuth2Error(ErrorCode::InvalidGrant);
        }
        try {
            if (($record->challenge !== null && $verifier === null) || ($verifier !== null && !Pkce::valid($verifier))) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
            if (($record->challenge === null ? $verifier !== null : ($record->challengeMethod !== 'S256' || !Pkce::verify($verifier, $record->challenge)))
                || $record->client->registration()->id !== $client->registration()->id || $record->redirectUri !== ($fields['redirect_uri'] ?? null)) {
                throw new OAuth2Error(ErrorCode::InvalidGrant);
            }
            if ($record->challenge === null && ($this->s->authorizationCode->requirePkce || !$confidential || $this->s->keys === null
                || $record->nonce === null || $record->nonce === '' || $record->scope?->contains(new Scope('openid')) !== true)) {
                throw new OAuth2Error(ErrorCode::InvalidGrant);
            }
            if ($record->dpopJkt !== null && $record->dpopJkt !== $binding?->jkt) {
                throw new OAuth2Error(ErrorCode::InvalidGrant);
            }
            if ($this->s->resourceIndicatorsEnabled() && isset($fields['resource']) && $record->resource !== $fields['resource']) {
                throw new OAuth2Error(ErrorCode::InvalidTarget);
            }
        } catch (OAuth2Error $error) {
            if (!$codes->revoke($raw) && ($confidential || ($verifier !== null && Pkce::valid($verifier)))) {
                $this->revokeCode($store, $raw, $client, $confidential ? null : hash('sha256', $verifier));
            }
            throw $error;
        }
        return $record;
    }

    /**
     * @param TClient $client
     * @return RefreshToken<TClient,TUser>
     */
    private function refresh(ClientInterface $client, #[\SensitiveParameter] string $raw, ?TokenConfirmation $binding): RefreshToken
    {
        $store = $this->s->tokens;
        if ($raw === Secret::PLACEHOLDER || !$store instanceof RefreshTokenStoreInterface) {
            throw new OAuth2Error(ErrorCode::InvalidGrant);
        }
        $active = self::lookup(fn() => $store->getRefreshToken($raw));
        $record = $active ?? self::lookup(fn() => $store->getRevokedRefreshToken($raw));
        if ($record === null || $record->token->client->registration()->id !== $client->registration()->id
            || ($record->token->confirmation !== null && ($binding === null || !hash_equals($record->token->confirmation->jkt, $binding->jkt)))) {
            throw new OAuth2Error(ErrorCode::InvalidGrant);
        }
        if ($active === null) {
            $options = $this->s->refreshToken;
            $elapsed = $this->s->clock->now()->getTimestamp() - ($record->rotatedAt?->getTimestamp() ?? 0);
            if ($record->familyId !== null && $record->rotatedAt !== null && $options !== null
                && !($options->replayGraceSeconds > 0 && $elapsed >= -300 && $elapsed <= $options->replayGraceSeconds + 300
                && $store->isWithinReplayGrace($record, $options->replayGraceSeconds) && $store->hasLiveRefreshToken($record->familyId))) {
                self::lookup(fn() => $store->revokeFamily($record->familyId));
                if ($options->onReuse !== null) {
                    $notify = $options->onReuse;
                    $this->observe(static fn() => $notify($record));
                }
            }
            throw new OAuth2Error(ErrorCode::InvalidGrant);
        }
        if (Expiry::stored($active->refreshTokenExpiresAt, $this->s->clock->now())) {
            throw new OAuth2Error(ErrorCode::InvalidGrant);
        }
        return $active;
    }

    /**
     * @param Token<TClient,TUser>|RefreshToken<TClient,TUser> $issued
     * @return array<string,mixed>
     */
    private function response(#[\SensitiveParameter] Token|RefreshToken $issued, bool $eligible, #[\SensitiveParameter] ?string $prepared = null, bool $refresh = false): array
    {
        $s = $this->s;
        $token = $issued instanceof RefreshToken ? $issued->token : $issued;
        $now = $s->clock->now()->getTimestamp();
        $response = ['access_token' => $token->accessToken->expose(),'token_type' => $token->confirmation === null ? 'Bearer' : 'DPoP'];
        if ($issued instanceof RefreshToken) {
            $response['refresh_token'] = $issued->refreshToken->expose();
        }
        if ($token->accessTokenExpiresAt !== null) {
            $response['expires_in'] = max(0, $token->accessTokenExpiresAt->getTimestamp() - $now);
        }
        if ($token->scope !== null && $token->scope->tokens !== []) {
            $response['scope'] = (string) $token->scope;
        }
        if ($prepared !== null) {
            $response['id_token'] = $prepared;
        } elseif ($eligible && $token->user !== null && $s->keys !== null && $token->scope?->contains(new Scope('openid')) === true) {
            $client = $token->client->registration();
            $context = $token->authenticationContext;
            $claims = ['iss' => $s->issuer,'sub' => $token->user->id(),'aud' => $client->id,'iat' => $now,'exp' => $now + 3600,
                'act' => JwtTokenGenerator::actor($token->actor),'nonce' => $token->nonce,'auth_time' => $context?->authTime?->getTimestamp(),'acr' => $context?->acr,'amr' => $context?->amr];
            if ($s->claims !== null) {
                $claims += (array) ($s->claims)($token->user, $token->scope);
            }
            $id = $s->keys->sign((object) array_filter($claims, static fn(mixed $v): bool => $v !== null), algorithm: $client->idTokenSignedResponseAlg?->value);
            $bytes = strlen($id->expose());
            if ($bytes <= $s->maxIdTokenBytes) {
                $response['id_token'] = $id->expose();
            } elseif ($refresh) {
                $this->observe(fn() => $this->logger?->warning('Omitted oversized ID token from refresh response', ['bytes' => $bytes,'maxIdTokenBytes' => $s->maxIdTokenBytes]));
            } else {
                throw new OAuth2Error(ErrorCode::ServerError);
            }
        }
        json_encode($response, JSON_THROW_ON_ERROR);
        return $response;
    }

    /**
     * @param Token<TClient,TUser>|RefreshToken<TClient,TUser> $issued
     * @param AuthorizationCode<TClient,TUser>|null $code
     * @param DeviceAuthorization<TClient,TUser>|null $device
     * @param RefreshToken<TClient,TUser>|null $prior
     * @return Token<TClient,TUser>|RefreshToken<TClient,TUser>
     */
    private function commit(#[\SensitiveParameter] Token|RefreshToken $issued, #[\SensitiveParameter] ?AuthorizationCode $code, #[\SensitiveParameter] ?RefreshToken $prior, bool $confidential, #[\SensitiveParameter] string $raw, #[\SensitiveParameter] ?DeviceAuthorization $device): Token|RefreshToken
    {
        $store = $this->s->tokens;
        if ($device !== null) {
            if (!$store instanceof DeviceCodeTokenStoreInterface) {
                throw new \LogicException('Missing atomic device exchange');
            }
            try {
                $result = $store->exchangeDeviceCode($raw, $device, $issued);
                if ($result instanceof Refused) {
                    throw $result->error;
                }
            } catch (OAuth2Error $error) {
                if (!$error->upstream && $error->status < 500) {
                    $this->s->devices?->revoke($device->key());
                }
                throw $error;
            }
            if ($result === Claimed::AlreadyUsed) {
                throw new OAuth2Error(ErrorCode::InvalidGrant, 'device_code already used');
            }
            return $result->token;
        }
        if ($code !== null) {
            if (!$store instanceof AuthorizationCodeTokenStoreInterface) {
                throw new \LogicException('Missing atomic exchange');
            }
            try {
                $result = $store->exchangeCode($raw, $code, $issued);
                if ($result instanceof Refused) {
                    throw $result->error;
                }
            } catch (OAuth2Error $error) {
                if ($error->upstream || $error->status >= 500 || $this->s->authorizationCode?->codes->revoke($raw) === true) {
                    throw $error;
                }
                $refusal = $error;
                $result = Claimed::AlreadyUsed;
            }
            if ($result === Claimed::AlreadyUsed) {
                $token = $issued instanceof RefreshToken ? $issued->token : $issued;
                if ($confidential || $token->codeVerifierHash !== null) {
                    $this->revokeCode($store, $raw, $token->client, $confidential ? null : $token->codeVerifierHash);
                }
                throw $refusal ?? new OAuth2Error(ErrorCode::InvalidGrant, 'code already used');
            }
            return $result->token;
        } elseif ($prior !== null) {
            if (!$store instanceof RefreshTokenStoreInterface || !$issued instanceof RefreshToken) {
                throw new OAuth2Error(ErrorCode::InvalidGrant);
            }
            /** @var RefreshTokenStoreInterface<TClient,TUser> $store */
            $saved = $store->rotate($prior, $issued) ?? throw new OAuth2Error(ErrorCode::InvalidGrant);
            $expected = $issued->token->scope;
            $same = $expected === null || $saved->token->scope === null
                ? $saved->token->scope === $expected
                : $saved->token->scope->equals($expected);
            if (!$same || ($saved->refreshScope !== null && !$saved->refreshScope->satisfiedBy($issued->refreshScope ?? $expected))) {
                if ($issued->familyId !== null) {
                    $store->revokeFamily($issued->familyId);
                }
                throw new OAuth2Error(ErrorCode::ServerError);
            }
            return $saved;
        } elseif ($issued instanceof Token) {
            return $store->save($issued);
        } else {
            return $store->saveRefreshToken($issued);
        }
    }
}

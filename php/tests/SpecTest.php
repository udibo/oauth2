<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Yaml\Yaml;
use Udibo\OAuth2\{DefaultTokenPolicy,ErrorCode,OAuth2Error,SystemClock};
use Udibo\OAuth2\Bff\{Bff,BffPaths};
use Udibo\OAuth2\Client\{ClientHttp,IdTokenVerifier};
use Udibo\OAuth2\Identity\{DefaultAccountLockout,DefaultRateLimiter,ExternalAuthError,ExternalHttp,ExternalIdTokens,IdentityService,IdentityError,IdentityErrorCode,MfaService,Pbkdf2PasswordHasher};
use Udibo\OAuth2\Resource\{ResourceServer,JwksTokenReader};
use Udibo\OAuth2\Server\{AuthorizationServer,ClientTokenSizes};
use Udibo\OAuth2\Store\{MemoryLockoutStore,MemoryRateLimitStore,ReferenceTokenStore};

require_once __DIR__ . "/VectorsTest.php";

/** Bind spec values to the parameters and constants actually used by PHP. */
final class SpecTest extends TestCase
{
    private static function spec(string $name): array
    {
        return Yaml::parseFile("../spec/$name.yaml");
    }

    private static function parameter(string $type, string $name, string $method = '__construct'): mixed
    {
        return (new ReflectionParameter([$type, $method], $name))->getDefaultValue();
    }

    private static function constantValue(string $type, string $name): mixed
    {
        return (new ReflectionClassConstant($type, $name))->getValue();
    }

    private static function defaults(string $name, array $actual): void
    {
        $rows = self::spec($name)['defaults'];
        $expected = array_column($rows, 'value', 'name');
        self::assertCount(count($rows), $expected);
        ksort($actual);
        ksort($expected);
        self::assertSame($expected, $actual);
    }

    public function testProtocolDefaults(): void
    {
        self::defaults('defaults', [
            'authorization_code_lifetime' => self::parameter(ReferenceTokenStore::class, 'lifetimeSeconds', 'authorizationCodes'),
            'access_token_lifetime' => self::parameter(DefaultTokenPolicy::class, 'accessTokenLifetimeSeconds'),
            'refresh_token_lifetime' => self::parameter(DefaultTokenPolicy::class, 'refreshTokenLifetimeSeconds'),
            'device_code_lifetime' => self::parameter(ReferenceTokenStore::class, 'lifetimeSeconds', 'devices'),
            'device_code_interval' => self::parameter(ReferenceTokenStore::class, 'intervalSeconds', 'devices'),
            'pbkdf2_iterations' => self::parameter(Pbkdf2PasswordHasher::class, 'iterations'),
            'pbkdf2_legacy_iterations' => self::constantValue(Pbkdf2PasswordHasher::class, 'HISTORICAL'),
            'max_request_body_bytes' => self::parameter(AuthorizationServer::class, 'maxRequestBodyBytes'),
            'max_token_body_bytes' => self::parameter(ResourceServer::class, 'maxTokenBodyBytes'),
            'max_response_bytes' => ClientHttp::MAX_RESPONSE_BYTES,
            'max_key_set_bytes' => ClientHttp::MAX_KEY_SET_BYTES,
            'max_id_token_bytes' => ClientTokenSizes::DEFAULT_MAX_ID_TOKEN_BYTES,
            'max_access_token_bytes' => ClientTokenSizes::DEFAULT_MAX_ACCESS_TOKEN_BYTES,
            'resource_server_clock_skew' => self::parameter(ResourceServer::class, 'clockSkewSeconds'),
            'jwks_token_reader_clock_skew' => self::parameter(JwksTokenReader::class, 'clockSkewSeconds'),
            'id_token_clock_tolerance' => self::constantValue(IdTokenVerifier::class, 'CLOCK_TOLERANCE_SECONDS'),
            'request_timeout' => intdiv(self::parameter(ClientHttp::class, 'timeoutMs'), 1000),
            'jwks_fetch_timeout' => intdiv(self::parameter(JwksTokenReader::class, 'fetchTimeoutMs'), 1000),
            'realm' => self::parameter(ResourceServer::class, 'realm'),
            'discovery_cache_control' => self::constantValue(AuthorizationServer::class, 'DISCOVERY_CACHE'),
            'jwks_cache_control' => self::constantValue(AuthorizationServer::class, 'JWKS_CACHE'),
        ]);
        self::assertSame(self::parameter(ResourceServer::class, 'realm'), self::parameter(AuthorizationServer::class, 'realm'));
    }

    public function testIdentityDefaultsAndErrors(): void
    {
        self::defaults('identity', [
            'failed_sign_in_floor_ms' => self::parameter(IdentityService::class, 'failedSignInFloorMs'),
            'lockout_max_attempts' => self::parameter(DefaultAccountLockout::class, 'maxAttempts'),
            'lockout_duration_ms' => self::parameter(DefaultAccountLockout::class, 'lockDurationMs'),
            'lockout_store_ttl_ms' => self::parameter(MemoryLockoutStore::class, 'ttlMs'),
            'lockout_store_max_entries' => self::parameter(MemoryLockoutStore::class, 'maxEntries'),
            'rate_limit' => self::parameter(DefaultRateLimiter::class, 'limit'),
            'rate_window_ms' => self::parameter(DefaultRateLimiter::class, 'windowMs'),
            'rate_store_max_entries' => self::constantValue(MemoryRateLimitStore::class, 'MAX_ENTRIES'),
            'recovery_code_count' => self::parameter(MfaService::class, 'recoveryCodeCount'),
            'external_jwks_ttl_ms' => self::constantValue(ExternalIdTokens::class, 'TTL_MS'),
            'external_jwks_refetch_interval_ms' => self::constantValue(ExternalIdTokens::class, 'COOLDOWN_MS'),
            'provider_text_max_chars' => self::constantValue(ExternalAuthError::class, 'MAX_CHARS'),
            'external_provider_response_bytes' => self::parameter(ExternalHttp::class, 'limit', 'json'),
            'external_provider_timeout_ms' => self::parameter(ClientHttp::class, 'timeoutMs'),
        ]);
        $errors = self::spec('identity')['errors'];
        self::assertCount(count(IdentityErrorCode::cases()), $errors);
        foreach ($errors as $row) {
            $code = IdentityErrorCode::from($row['code']);
            $delay = match ($row['retry_after']) {
                'required' => 1000,
                'never' => null,
            };
            $error = new IdentityError($code, retryAfterMs: $delay);
            self::assertSame($row['status'], $error->getCode());
            self::assertSame($delay, $error->retryAfterMs);
            try {
                new IdentityError($code, retryAfterMs: $delay === null ? 1000 : null);
                self::fail('Unexpected retry policy for ' . $row['code']);
            } catch (InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testBrowserDefaultsAndScenarioLinks(): void
    {
        $paths = new BffPaths();
        $prefix = self::parameter(Bff::class, 'secure') ? '__Host-' : '';
        self::defaults('bff', [
            'login_path' => $paths->login,
            'callback_path' => $paths->callback,
            'session_path' => $paths->session,
            'logout_path' => $paths->logout,
            'session_cookie' => $prefix . self::constantValue(Bff::class, 'SESSION_COOKIE'),
            'login_state_cookie' => $prefix . self::constantValue(Bff::class, 'LOGIN_COOKIE'),
            'session_cookie_same_site' => self::parameter(Bff::class, 'sameSite'),
            'login_state_cookie_same_site' => self::parameter(Bff::class, 'sameSite'),
            'csrf_enabled' => self::parameter(Bff::class, 'csrf'),
            'csrf_header' => self::parameter(Bff::class, 'csrfHeader'),
            'rp_initiated_logout' => self::parameter(Bff::class, 'rpInitiatedLogout'),
            'backchannel_logout' => self::parameter(Bff::class, 'backchannelReplay') !== null,
            'backchannel_path' => $paths->backchannel,
        ]);
        foreach (['bff' => 'checked_by','identity' => 'scenarios'] as $suite => $key) {
            $ids = [];
            foreach (glob("../conformance/$suite-scenarios/*.yaml") as $file) {
                foreach ((new Symfony\Component\Yaml\Parser(128, 1024))->parseFile($file)['scenarios'] as $scenario) {
                    self::assertArrayNotHasKey($scenario['id'], $ids);
                    $ids[$scenario['id']] = true;
                }
            }
            $spec = self::spec($suite);
            $covered = [];
            foreach ([...$spec['rules'], ...($suite === 'bff' ? $spec['defaults'] : [])] as $rule) {
                self::assertNotEmpty($rule[$key]);
                foreach ($rule[$key] as $id) {
                    self::assertArrayHasKey($id, $ids);
                    $covered[$id] = true;
                }
            }
            if ($suite === 'bff') {
                self::assertSame([], array_diff_key($ids, $covered));
            }
        }
    }

    public function testErrorHeaders(): void
    {
        $spec = self::spec('errors');
        $factory = new Psr17Factory();
        $resource = new ResourceServer(static fn() => null, new SystemClock(), $factory, $factory);
        foreach ($spec['errors'] as $row) {
            $code = ErrorCode::from($row['code']);
            self::assertSame(array_map(strtolower(...), $row['headers'] ?? []), $code->metadata()['headers']);
            $error = new OAuth2Error($code);
            foreach ([false,true] as $present) {
                $client = $error->toOAuthResponse($factory, $factory, $present);
                foreach ($spec['responses']['client_authenticated']['headers'] as $header) {
                    $applies = !isset($header['when']) || ($present && in_array($row['status'], $header['when']['status'], true));
                    $expected = str_replace('{realm}', self::parameter(AuthorizationServer::class, 'realm'), $header['value']);
                    self::assertSame($applies ? $expected : '', $client->getHeaderLine($header['name']));
                }
            }
            $response = $resource->refuse($error);
            foreach ($spec['responses']['bearer_protected']['headers'] as $header) {
                $actual = $response->getHeaderLine($header['name']);
                if (!in_array($row['status'], $header['when']['status'], true)) {
                    self::assertSame('', $actual);
                    continue;
                }
                self::assertStringStartsWith(str_replace('{realm}', self::parameter(ResourceServer::class, 'realm'), $header['value']), $actual);
                self::assertSame($row['bearer_challenge'], str_contains($actual, 'error="' . $row['code'] . '"'));
            }
        }
    }

    public function testPermissionAndTextVectorLinks(): void
    {
        $groups = [];
        foreach (VectorsTest::vectors() as [$group,$row]) {
            $groups[$group] = true;
            if ($group === 'check-answer/cases') {
                $answers[$row->rule][] = $row->accepted;
            }
        }
        foreach (self::spec('check')['rules'] as $rule) {
            self::assertContains(false, $answers[$rule['id']]);
            unset($answers[$rule['id']]);
        }
        self::assertSame([], $answers);
        foreach (self::spec('text')['rules'] as $rule) {
            if ($rule['id'] === 'length-units') {
                self::assertSame(256, self::constantValue(Udibo\OAuth2\Resource\DpopVerifier::class, 'MAX_JTI_UNITS'));
                self::assertSame(512, self::constantValue(IdTokenVerifier::class, 'MAX_SID_UNITS'));
                continue;
            }
            if ($rule['vector'] === 'basic-auth.json') {
                self::assertArrayHasKey('basic-auth/parse', $groups);
                self::assertArrayHasKey('basic-auth/encode', $groups);
            } else {
                self::assertArrayHasKey('text/' . $rule['vector'], $groups);
            }
        }
    }

    public function testPresence(): void
    {
        $fields = array_column(self::spec('presence')['fields'], null, 'name');
        self::assertEqualsCanonicalizing(['auth-request-max-age','passkey-assertion-user-handle'], array_keys($fields));
        foreach ($fields as $field) {
            foreach (['absent','null','value'] as $case) {
                self::assertNotEmpty($field[$case]);
            }
        }
        $args = [new Udibo\OAuth2\Secret('fixture'), new DateTimeImmutable('@1700000000')];
        foreach ([[],['maxAge' => null],['maxAge' => 0]] as $options) {
            $record = new Udibo\OAuth2\AuthRequestRecord(...$args, ...$options);
            $stored = Udibo\OAuth2\Store\StoredAuthRequestRecord::fromRecord($record);
            $data = json_decode($stored->document()->expose(), flags: JSON_THROW_ON_ERROR);
            self::assertSame(array_key_exists('maxAge', $options), property_exists($data, 'maxAge'));
            self::assertSame($record->maxAge, $stored->restore()->maxAge);
        }
        // The identity harness replays both refusal steps against WebAuthn.
        $scenarios = Yaml::parseFile('../conformance/identity-scenarios/passkeys.yaml')['scenarios'];
        $case = array_column($scenarios, null, 'id')['identity.passkeys.user-handle-must-name-the-owner'];
        $handles = [];
        foreach ($case['steps'] as $step) {
            $request = $step['args']['response']['$webauthn'] ?? [];
            if (array_key_exists('user_handle', $request)) {
                $handles[] = $request['user_handle'];
                self::assertSame('refused', $step['expect']['ok']['status']);
            }
        }
        self::assertContains(null, $handles);
        self::assertNotEmpty(array_filter($handles, is_string(...)));
    }
}

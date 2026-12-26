<?php

declare(strict_types=1);

use Nyholm\Psr7\{Factory\Psr17Factory,Response};
use Psr\Http\Message\{RequestInterface,ResponseInterface};
use Udibo\OAuth2\{AuthRequestRecord, OAuth2Error, Scope,Secret,TokenTypeHint};
use Udibo\OAuth2\Client\{ClientAuthentication,ClientHttp,DirectClient,DiscoveryCacheEntry,DiscoveryCacheInterface,DpopProof,NetworkGuardInterface,TokenBundle};
use Udibo\OAuth2\Store\AuthRequestStorageInterface;
use Udibo\OAuth2\Testing\ManualClock;

/** Only the dev runner's loopback server is reachable through this transport. */
final class FixtureHttp implements NetworkGuardInterface
{
    public function sendRequest(RequestInterface $request): ResponseInterface
    {
        return $this->sendBounded($request, 10000, true);
    }

    public function sendBounded(#[SensitiveParameter] RequestInterface $request, int $timeoutMs, bool $allowPrivateNetwork): ResponseInterface
    {
        $uri = $request->getUri();
        if (!$allowPrivateNetwork || $uri->getScheme() !== 'http' || $uri->getHost() !== '127.0.0.1' || $uri->getPort() === null) {
            throw new RuntimeException('Expected an ephemeral loopback fixture');
        }
        $handle = curl_init((string) $uri);
        $headers = [];
        foreach ($request->getHeaders() as $name => $values) {
            foreach ($values as $value) {
                $headers[] = "$name: $value";
            }
        }
        $received = [];
        curl_setopt_array($handle, [
            CURLOPT_CUSTOMREQUEST => $request->getMethod(),CURLOPT_RETURNTRANSFER => true,
            CURLOPT_MAXFILESIZE => 262144,CURLOPT_FOLLOWLOCATION => false,CURLOPT_PROXY => '',CURLOPT_TIMEOUT_MS => $timeoutMs,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_HEADERFUNCTION => static function ($handle, $line) use (&$received) {
                if (str_contains($line, ':')) {
                    [$name,$value] = explode(':', $line, 2);
                    $received[strtolower($name)][] = trim($value);
                }
                return strlen($line);
            },
        ]);
        $body = (string) $request->getBody();
        if ($body !== '') {
            curl_setopt($handle, CURLOPT_POSTFIELDS, $body);
        }
        $response = curl_exec($handle);
        if (!is_string($response)) {
            throw new RuntimeException('Fixture request failed');
        }
        return new Response(curl_getinfo($handle, CURLINFO_RESPONSE_CODE), $received, $response);
    }
}

/** Dev-only state serialized as JSON in the harness transaction on shared-nothing runs. */
final class ClientHarness implements AuthRequestStorageInterface, DiscoveryCacheInterface
{
    private ManualClock $clock;
    private ?DpopProof $proof = null;

    public function __construct(private stdClass $state)
    {
        $this->clock = new ManualClock(new DateTimeImmutable('@' . $state->now));
    }

    public function resolve(string $issuer, Closure $load): DiscoveryCacheEntry
    {
        if (!isset($this->state->document) || $this->state->expiry <= $this->state->now) {
            $this->state->document = $load();
            $this->state->expiry = $this->state->now + 3600;
        }
        return new DiscoveryCacheEntry($this->state->document, new DateTimeImmutable('@' . $this->state->expiry));
    }

    public function get(#[SensitiveParameter] string $state): ?AuthRequestRecord
    {
        $row = $this->state->requests->{hash('sha256', $state)} ?? null;
        return $row === null ? null : new AuthRequestRecord(new Secret($row->verifier), new DateTimeImmutable('@' . $row->time), scope: $row->scope);
    }

    public function set(#[SensitiveParameter] string $state, #[SensitiveParameter] AuthRequestRecord $value): void
    {
        $this->state->requests->{hash('sha256', $state)} = (object) ['verifier' => $value->codeVerifier->expose(),'scope' => $value->scope,'time' => $value->createdAt->getTimestamp()];
    }

    public function take(#[SensitiveParameter] string $state): ?AuthRequestRecord
    {
        $row = $this->get($state);
        $this->delete($state);
        return $row;
    }

    public function delete(#[SensitiveParameter] string $state): void
    {
        unset($this->state->requests->{hash('sha256', $state)});
    }

    public function clear(): void
    {
        $this->state->requests = new stdClass();
    }

    private function client(): DirectClient
    {
        $c = $this->state->config;
        $factory = new Psr17Factory();
        $http = new ClientHttp(new FixtureHttp(), $factory, $factory, $c->timeout_ms ?? 10000, $c->allow_private_network ?? true);
        $proof = isset($this->state->privateKey) ? new DpopProof(openssl_pkey_get_private($this->state->privateKey)) : null;
        $this->proof = $proof;
        foreach ($this->state->nonces ?? [] as $origin => $nonce) {
            $proof?->remember($origin, $nonce);
        }
        return new DirectClient(
            $http,
            $this->clock,
            $this,
            $c->issuer,
            $c->client_id,
            $c->redirect_uri ?? 'https://rp.example/callback',
            isset($c->client_secret) ? new Secret($c->client_secret) : null,
            isset($c->token_endpoint_auth_method) ? ClientAuthentication::from($c->token_endpoint_auth_method) : null,
            $this,
            isset($c->endpoints) ? (array) $c->endpoints : null,
            $proof,
        );
    }

    private function tokens(): TokenBundle
    {
        $t = $this->state->tokens;
        return new TokenBundle(
            new Secret($t->access_token),
            $t->token_type,
            isset($t->expires_at) ? new DateTimeImmutable('@' . $t->expires_at) : null,
            $t->scope ?? null,
            isset($t->refresh_token) ? new Secret($t->refresh_token) : null,
            isset($t->id_token) ? new Secret($t->id_token) : null,
            $this->state->subject ?? null,
        );
    }

    private function remember(#[SensitiveParameter] TokenBundle $tokens): stdClass
    {
        $this->state->subject = $tokens->subject;
        return $this->state->tokens = (object) array_filter([
            'access_token' => $tokens->accessToken->expose(),'refresh_token' => $tokens->refreshToken?->expose(),
            'token_type' => $tokens->tokenType,'scope' => $tokens->scope,'id_token' => $tokens->idToken?->expose(),
            'expires_at' => $tokens->accessTokenExpiresAt?->getTimestamp(),
        ], static fn($v) => $v !== null);
    }

    public function dispatch(string $command, #[SensitiveParameter] stdClass $input): array
    {
        try {
            return [200,$this->execute($command, $input)];
        } catch (OAuth2Error $error) {
            return [400,['error' => $error->error->value,'error_description' => $error->error->value]];
        } catch (Udibo\OAuth2\Client\RefreshedRequestException $failure) {
            $this->remember($failure->tokens);
            return [400,['error' => 'client_error','error_description' => 'Resource request failed']];
        } catch (Throwable) {
            return [400,['error' => 'client_error','error_description' => 'Client operation refused']];
        } finally {
            // Each command rebuilds the client, including in the SQLite worker.
            // Snapshot only the nonce cache actually maintained by the library.
            if ($this->proof !== null) {
                $this->state->nonces = (new ReflectionProperty(DpopProof::class, 'nonces'))->getValue($this->proof);
            }
        }
    }

    private function execute(string $command, #[SensitiveParameter] stdClass $input): array|stdClass
    {
        if ($command === 'configure') {
            $allowed = ['issuer','client_id','client_secret','token_endpoint_auth_method','redirect_uri','timeout_ms','allow_private_network','dpop','endpoints'];
            if (array_diff(array_keys((array) $input), $allowed) !== []) {
                throw new InvalidArgumentException('Unknown setting');
            }
            $this->clear();
            unset($this->state->nonces,$this->state->tokens,$this->state->privateKey,$this->state->subject,$this->state->document);
            if ($input->dpop ?? false) {
                $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC,'curve_name' => 'prime256v1']);
                if (!openssl_pkey_export($key, $private)) {
                    throw new RuntimeException('Key generation failed');
                }
                $this->state->privateKey = $private;
            }
            $this->state->config = $input;
            $this->client();
            return new stdClass();
        }
        $client = $this->client();
        $scope = isset($input->scope) ? new Scope($input->scope) : null;
        switch ($command) {
            case 'authorize':
                return ['url' => $client->login($scope, (array) ($input->extra ?? []))->url->expose()];
            case 'callback':
                return $this->remember($client->callback($input->url));
            case 'refresh':
                return $this->remember($client->refresh($this->tokens(), $scope));
            case 'logout':
                $client->logout($this->tokens(), function (): void {
                    unset($this->state->tokens, $this->state->subject);
                });
                return (object) ['cleared' => !isset($this->state->tokens)];
            case 'revoke':
                $hint = TokenTypeHint::from($input->token_type_hint);
                $client->revoke($hint === TokenTypeHint::AccessToken ? $this->tokens()->accessToken : $this->tokens()->refreshToken, $hint);
                return new stdClass();
            case 'device_authorize':
                $prompt = $client->authorizeDevice($scope);
                return array_filter(['device_code' => $prompt->deviceCode->expose(),'user_code' => $prompt->userCode->expose(),
                    'verification_uri' => $prompt->verificationUri,'expires_in' => $prompt->expiresInSeconds,'interval' => $prompt->intervalSeconds,
                    'verification_uri_complete' => $prompt->verificationUriComplete?->expose()], static fn($v) => $v !== null);
            case 'device_poll':
                return $this->remember($client->pollDeviceToken(new Secret($input->device_code), $input->interval ?? 5, waitSeconds: function (int $seconds): void {
                    $this->clock->advance($seconds);
                    $this->state->now += $seconds;
                }));
            case 'request':
                $req = new Nyholm\Psr7\Request($input->method, $input->url, [], $input->body ?? null);
                $result = $client->request($req, $this->tokens());
                $this->remember($result->tokens);
                $body = (string) $result->response->getBody();
                try {
                    $body = json_decode($body, flags: JSON_THROW_ON_ERROR);
                } catch (JsonException) {
                }
                $headers = [];
                foreach ($result->response->getHeaders() as $key => $values) {
                    $headers[strtolower($key)] = implode(', ', $values);
                }
                return ['status' => $result->response->getStatusCode(),'body' => $body,'headers' => (object) $headers];
            default:
                throw new InvalidArgumentException('Unknown client command');
        }
    }
}

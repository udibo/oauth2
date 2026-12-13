<?php

declare(strict_types=1);

use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Udibo\OAuth2\Testing\ManualClock;

require_once __DIR__ . '/BffHarness.php';
require_once __DIR__ . '/IdentityHarness.php';
require_once __DIR__ . '/ClientHarness.php';
require_once __DIR__ . '/ResourceHarness.php';
require_once __DIR__ . '/ServerHarness.php';

/** Test-only seed and clock handler. Each SQLite request has a fresh instance. */
final class Harness implements RequestHandlerInterface
{
    private ?IdentityHarness $identity = null;
    private ?stdClass $state = null;

    public function __construct(private readonly ?PDO $store = null, private readonly ?ServerHarness $server = null, private readonly ?BffHarness $browser = null)
    {
        $store?->exec('CREATE TABLE IF NOT EXISTS harness (id INTEGER PRIMARY KEY, state TEXT NOT NULL)');
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        if ($this->store === null) {
            return $this->dispatch($request);
        }
        $this->store->exec('BEGIN IMMEDIATE');
        try {
            $record = $this->store->query('SELECT state FROM harness WHERE id = 1')->fetchColumn();
            $this->state = $record === false ? null : json_decode($record, flags: JSON_THROW_ON_ERROR);
            $response = $this->dispatch($request);
            if ($this->state !== null) {
                $this->store->prepare('INSERT OR REPLACE INTO harness VALUES (1, ?)')->execute([json_encode($this->state, JSON_THROW_ON_ERROR)]);
            }
            $this->store->exec('COMMIT');
            return $response;
        } catch (Throwable $error) {
            $this->store->exec('ROLLBACK');
            throw $error;
        }
    }

    private function dispatch(ServerRequestInterface $request): ResponseInterface
    {
        $path = $request->getUri()->getPath();
        if ($this->browser !== null && isset($this->state->bff) && !str_starts_with($path, '/__conformance/')) {
            return $this->browser->build($this->state)->handle($request);
        }
        if ($this->server !== null && isset($this->state->seed) && (!str_starts_with($path, '/__conformance/') || $path === '/__conformance/device')) {
            return $this->server->handle($request, $this->state);
        }
        if ($this->state !== null && $path === '/__resource') {
            return ResourceHarness::serve($request, $this->state);
        }
        if (!str_starts_with($path, '/__conformance/')) {
            return $this->state === null ? self::json(503, ['error' => 'not_seeded']) : self::json(501, ['error' => 'not_implemented']);
        }
        try {
            if ($path === '/__conformance/identity/reset' && $request->getMethod() === 'POST') {
                $this->identity = new IdentityHarness();
                $this->state = (object) ['identity' => true];
                return self::json(204);
            }
            if (isset($this->state->identity) && (str_starts_with($path, '/__conformance/identity/') || $path === '/__conformance/clock')) {
                if ($this->identity === null) {
                    $this->identity = isset($this->state->snapshot) ? IdentityHarness::restore($this->state->snapshot) : new IdentityHarness();
                }
                $body = (string) $request->getBody();
                $input = $body === '' ? new stdClass() : json_decode($body, flags: JSON_THROW_ON_ERROR);
                if (!$input instanceof stdClass) {
                    throw new InvalidArgumentException('Expected identity object');
                }
                [$status, $answer] = $this->identity->dispatch($request->getMethod(), basename($path), $input);
                if ($this->store !== null) {
                    $this->state->snapshot = $this->identity->snapshot();
                }
                return self::json($status, $answer);
            }
            $input = json_decode((string) $request->getBody(), flags: JSON_THROW_ON_ERROR);
            if ($request->getMethod() !== 'POST' || !$input instanceof stdClass) {
                throw new InvalidArgumentException('Expected a JSON object via POST');
            }
            if ($this->browser !== null && $path === '/__conformance/bff/reset') {
                $this->browser->reset();
                $this->state = (object) ['now' => 1767225600,'key' => bin2hex(random_bytes(32))];
                return self::json(204);
            }
            if ($this->browser !== null && $path === '/__conformance/bff/configure' && isset($this->state->key)) {
                $this->state->bff = $input;
                $this->state->origin = 'http://' . $request->getHeaderLine('Host');
                $this->browser->build($this->state);
                return self::json(204);
            }
            if (str_starts_with($path, '/__conformance/client/')) {
                if ($path === '/__conformance/client/reset') {
                    $this->state = (object) ['now' => 1767225600,'client' => true];
                    return self::json(200, new stdClass());
                }
                if (!isset($this->state->client)) {
                    throw new InvalidArgumentException('Reset the client first');
                }
                [$status,$body] = (new ClientHarness($this->state))->dispatch(basename($path), $input);
                return self::json($status, $body);
            }
            if ($path === '/__conformance/reset') {
                $unsupported = array_diff(array_keys((array) $input), ['$comment', 'issuer', 'clock', 'random', 'signing_keys', 'clients', 'users', 'scopes', 'login', 'options']);
                if ($unsupported !== [] || ($this->server === null && property_exists($input, 'options') && (!$input->options instanceof stdClass || (array) $input->options !== []))) {
                    throw new InvalidArgumentException('Unsupported seed field or option');
                }
                $random = $input->random ?? 'system';
                if ($random !== 'system' && (!$random instanceof stdClass || !is_string($random->seed ?? null) || count((array) $random) !== 1)) {
                    throw new InvalidArgumentException('Invalid randomness configuration');
                }
                $now = $input->clock ?? 1767225600;
                if (!is_int($now)) {
                    throw new InvalidArgumentException('Invalid clock');
                }
                $this->server?->reset($input);
                $this->state = (object) ['seed' => $input, 'now' => $now, 'counter' => 0, 'remaining' => ''];
                return self::json(204);
            }
            if ($this->state === null) {
                throw new InvalidArgumentException('Reset the harness first');
            }
            if ($path === '/__conformance/clock' && count((array) $input) === 1) {
                $clock = new ManualClock(new DateTimeImmutable('@' . $this->state->now));
                if (is_int($input->advance ?? null)) {
                    $clock->advance($input->advance);
                } elseif (is_int($input->set ?? null)) {
                    $clock->set(new DateTimeImmutable('@' . $input->set));
                } else {
                    throw new InvalidArgumentException('Invalid clock update');
                }
                $this->state->now = $clock->now()->getTimestamp();
                return self::json(200, ['now' => $this->state->now]);
            }
            if ($path === '/__conformance/login') {
                $this->state->seed->login = $input;
                return self::json(204);
            }
            throw new InvalidArgumentException('Unsupported control');
        } catch (JsonException|InvalidArgumentException $error) {
            return self::json(400, ['error' => 'invalid_request', 'error_description' => $error->getMessage()]);
        }
    }

    private static function json(int $status, array|stdClass $body = []): ResponseInterface
    {
        $factory = new Psr17Factory();
        $response = $factory->createResponse($status);
        return $status === 204 ? $response : $response->withHeader('Content-Type', 'application/json')
            ->withBody($factory->createStream(json_encode($body, JSON_THROW_ON_ERROR)));
    }
}

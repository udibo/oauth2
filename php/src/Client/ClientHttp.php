<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\{RequestFactoryInterface, RequestInterface, ResponseInterface, StreamFactoryInterface};
use Udibo\OAuth2\{ErrorCode, NetworkAddress, OAuth2Error};

/** Request construction, endpoint checks and bounded JSON responses for a direct client. */
final readonly class ClientHttp
{
    /** @internal Bound key sets and discovery metadata. */
    public const MAX_KEY_SET_BYTES = 262144;
    /** @internal Bound protocol responses. */
    public const MAX_RESPONSE_BYTES = 65536;
    /** @internal Default deadline of one call to an authorization server. */
    public const DEFAULT_TIMEOUT_MS = 10000;

    /** @var \Closure(): int */
    private \Closure $ticks;

    /**
     * @param (\Closure(): int)|null $monotonicNanoseconds
     * Use a PSR-18 client with redirects disabled and a transport timeout at most timeoutMs.
     * For public-only DNS destinations use a NetworkGuardInterface transport.
     */
    public function __construct(
        private ClientInterface $client,
        private RequestFactoryInterface $requests,
        private StreamFactoryInterface $streams,
        private int $timeoutMs = self::DEFAULT_TIMEOUT_MS,
        private bool $allowPrivateNetwork = true,
        ?\Closure $monotonicNanoseconds = null,
    ) {
        $this->ticks = $monotonicNanoseconds ?? static fn(): int => (int) hrtime(true);
        if ($timeoutMs <= 0) {
            throw new \InvalidArgumentException('Expected a positive request timeout');
        }
    }

    /** @internal */
    public static function endpoint(string $url): string
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['host'], $parts['scheme']) || isset($parts['user']) || isset($parts['fragment'])
            || preg_match('/[\x00-\x20\x7f\\\\]/D', $url) !== 0 || str_contains($parts['host'], '%')) {
            throw new \InvalidArgumentException('Expected an absolute endpoint without user information or fragment');
        }
        $host = strtolower($parts['host']);
        if ($parts['scheme'] !== 'https' && !($parts['scheme'] === 'http' && in_array($host, ['127.0.0.1','[::1]','localhost'], true))) {
            throw new \InvalidArgumentException('Endpoints require HTTPS except on loopback');
        }
        return $url;
    }

    /** @internal */
    public function request(string $method, string $url, #[\SensitiveParameter] ?string $form = null): RequestInterface
    {
        $request = $this->requests->createRequest($method, self::endpoint($url));
        if ($form !== null) {
            $request = $request->withHeader('Content-Type', 'application/x-www-form-urlencoded')->withBody($this->streams->createStream($form));
        }
        return $request;
    }

    /** @internal */
    public function send(#[\SensitiveParameter] RequestInterface $request, ?int $limit = null, bool $successOnly = false, ?int $deadlineMs = null): ResponseInterface
    {
        $timeoutMs = min($deadlineMs ?? $this->timeoutMs, $this->timeoutMs);
        self::endpoint((string) $request->getUri());
        $start = ($this->ticks)();
        if (!$this->allowPrivateNetwork) {
            $ip = NetworkAddress::normalize($request->getUri()->getHost());
            if ($ip !== null && !NetworkAddress::isPublic($ip)) {
                throw new \RuntimeException('Private network destination refused');
            }
            if (!$this->client instanceof NetworkGuardInterface) {
                throw new \RuntimeException('Use a transport enforcing public network destinations');
            }
        }
        try {
            $response = $this->client instanceof NetworkGuardInterface
                ? $this->client->sendBounded($request, $timeoutMs, $this->allowPrivateNetwork)
                : $this->client->sendRequest($request);
        } catch (\Psr\Http\Client\ClientExceptionInterface) {
            throw new \RuntimeException('OAuth HTTP request failed');
        }
        $this->checkTime($start, $timeoutMs);
        if ($limit === null) {
            return $response;
        }
        if ($successOnly && ($response->getStatusCode() < 200 || $response->getStatusCode() >= 300)) {
            try {
                if ($response->getStatusCode() >= 400 && ($response->getBody()->getSize() !== null
                    || str_contains($response->getHeaderLine('Content-Type'), 'json'))) {
                    return $this->buffer($response, $limit, $start, $timeoutMs);
                }
            } catch (\Throwable) {
                // An unreadable refusal still carries its HTTP status and headers.
            } finally {
                try {
                    $response->getBody()->close();
                } catch (\Throwable) {
                    // Closing an optional body cannot override its status.
                }
            }
            return $response->withBody($this->streams->createStream(''));
        }
        return $this->buffer($response, $limit, $start, $timeoutMs);
    }

    private function buffer(ResponseInterface $response, int $limit, int $start, int $timeoutMs): ResponseInterface
    {
        $stream = $response->getBody();
        $body = '';
        while (true) {
            $chunk = $stream->read(8192);
            $this->checkTime($start, $timeoutMs);
            if ($chunk === '' && $stream->eof()) {
                break;
            }
            if ($chunk === '') {
                throw new \RuntimeException('Upstream stream stalled');
            }
            if (strlen($body) + strlen($chunk) > $limit) {
                throw new \UnexpectedValueException('Invalid or oversized upstream response');
            }
            $body .= $chunk;
        }
        return $response->withBody($this->streams->createStream($body));
    }

    private function checkTime(int $start, int $timeoutMs): void
    {
        if (($this->ticks)() - $start >= $timeoutMs * 1000000) {
            throw new \RuntimeException('OAuth HTTP deadline exceeded');
        }
    }

    /** @internal Try the OpenID document when the authorization-server document cannot be loaded for this issuer. */
    public function discover(string $issuer): \stdClass
    {
        $base = rtrim(self::endpoint($issuer), '/');
        $paths = [$base . '/.well-known/oauth-authorization-server', $base . '/.well-known/openid-configuration'];
        $prefix = parse_url($base, PHP_URL_PATH);
        if (is_string($prefix) && $prefix !== '') {
            // RFC 8414 section 3 inserts the well-known component before the issuer path.
            $paths[] = substr($base, 0, -strlen($prefix)) . '/.well-known/oauth-authorization-server' . $prefix;
        }
        foreach ($paths as $url) {
            try {
                $doc = $this->json($this->request('GET', $url));
                DiscoveryPolicy::check(DiscoveryPolicy::key($issuer), $doc);
                return $doc;
            } catch (\Throwable $error) {
                $last = $error;
            }
        }
        throw $last ?? new \LogicException('Missing discovery candidates');
    }
    /** @internal Fetch bounded discovery metadata or signing keys. */
    public function json(#[\SensitiveParameter] RequestInterface $request, ?int $deadlineMs = null): \stdClass
    {
        return self::decode($this->send($request->withHeader('Accept', 'application/json'), self::MAX_KEY_SET_BYTES, deadlineMs: $deadlineMs));
    }

    /** @internal Decode a buffered protocol response. */
    public static function decode(#[\SensitiveParameter] ResponseInterface $response, #[\SensitiveParameter] ?\Udibo\OAuth2\Secret $raw = null): \stdClass
    {
        $body = $raw?->expose() ?? (string) $response->getBody();
        if (str_starts_with($body, "\xef\xbb\xbf")) {
            $body = substr($body, 3);
        }
        $data = json_decode($body, depth: 64, flags: JSON_THROW_ON_ERROR);
        if (!$data instanceof \stdClass) {
            throw new \UnexpectedValueException('Expected a JSON object');
        }
        if ($response->getStatusCode() !== 200 || property_exists($data, 'error')) {
            $code = is_string($data->error ?? null) ? ErrorCode::tryFrom($data->error) : null;
            throw OAuth2Error::upstream($code ?? ErrorCode::ServerError);
        }
        return $data;
    }
}

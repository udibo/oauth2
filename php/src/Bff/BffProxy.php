<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Psr\Http\Message\{MessageInterface,ServerRequestInterface,ResponseInterface};
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\{Secret,OAuth2Error,ErrorCode};

/** Map a fixed browser path to a trusted resource server. Use a transport with redirects disabled. */
final readonly class BffProxy
{
    /** Request headers forwarded in addition to the server's bearer credential. */
    public const DEFAULT_FORWARD_HEADERS = ['accept','accept-language','content-language','content-type','if-match','if-modified-since','if-none-match','if-unmodified-since','range','user-agent','baggage','traceparent','tracestate','x-request-id'];
    private const HOP = ['connection','keep-alive','proxy-authenticate','proxy-authorization','te','trailer','transfer-encoding','upgrade','content-length'];
    private string $base;
    private string $path;
    private string $origin;
    /** @param list<string> $forwardHeaders Replace the default request allowlist. Credentials and forwarding headers stay blocked. */
    public function __construct(private ClientHttp $http, string $upstream, private string $prefix = '/api', private array $forwardHeaders = self::DEFAULT_FORWARD_HEADERS)
    {
        $this->base = rtrim(ClientHttp::endpoint($upstream), '/');
        $path = parse_url($this->base, PHP_URL_PATH);
        $this->path = is_string($path) ? $path : '';
        $this->origin = substr($this->base, 0, strlen($this->base) - strlen($this->path));
        if (str_contains($upstream, '?') || !str_starts_with($prefix, '/') || str_starts_with($prefix, '//') || str_ends_with($prefix, '/') || strpbrk($prefix, "?#\\") !== false) {
            throw new \InvalidArgumentException('Expected a fixed upstream and path prefix');
        }
        self::checkPath($this->path);
        self::checkPath($prefix);
    }
    /** Whether a path belongs to this mount. */
    public function matches(string $path): bool
    {
        return $path === $this->prefix || str_starts_with($path, $this->prefix . '/');
    }
    private static function checkPath(string $path): void
    {
        if (preg_match('/%(?![a-fA-F0-9]{2})/', $path) !== 0) {
            throw new \InvalidArgumentException('Malformed proxy path');
        }
        for ($i = 0;$i < 3;++$i) {
            if (!mb_check_encoding($path, 'UTF-8') || preg_match('~[\x00-\x1f\x7f]|(?:^|/)\.{1,2}(?:/|;|$)~', str_replace('\\', '/', $path)) !== 0) {
                throw new \InvalidArgumentException('Invalid proxy path');
            }
            $path = rawurldecode($path);
        }
    }
    /** @return list<string> */
    private static function named(MessageInterface $message): array
    {
        return array_map(trim(...), explode(',', strtolower($message->getHeaderLine('Connection'))));
    }
    /** @internal Forward a request after the BFF has authenticated the session and validated CSRF. */
    public function send(#[\SensitiveParameter] ServerRequestInterface $request, #[\SensitiveParameter] Secret $accessToken, string $csrfHeader): ResponseInterface
    {
        $path = $request->getUri()->getPath();
        if (!$this->matches($path) || $accessToken->expose() === '' || in_array(strtoupper($request->getMethod()), ['CONNECT','TRACE'], true)) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        }
        try {
            self::checkPath($path);
        } catch (\InvalidArgumentException) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        }
        $query = $request->getUri()->getQuery();
        $suffix = substr($path, strlen($this->prefix));
        $url = $this->base . ($suffix === '' ? '/' : $suffix) . ($query === '' ? '' : '?' . $query);
        $out = $this->http->request($request->getMethod(), $url)->withBody($request->getBody());
        $blocked = [...self::HOP,...self::named($request),'authorization','cookie','cookie2','accept-encoding','host','forwarded','dpop',strtolower($csrfHeader)];
        foreach ($this->forwardHeaders as $name) {
            $key = strtolower($name);
            if (!in_array($key, $blocked, true) && !str_starts_with($key, 'x-forwarded-') && $request->hasHeader($key)) {
                $out = $out->withHeader($key, $request->getHeader($key));
            }
        }
        $response = $this->http->send($out->withHeader('Authorization', 'Bearer ' . $accessToken->expose()));
        $blocked = [...self::HOP,...self::named($response),'set-cookie','set-cookie2'];
        foreach ($response->getHeaders() as $header => $values) {
            $key = strtolower($header);
            if (in_array($key, $blocked, true) || str_starts_with($key, 'access-control-')) {
                $response = $response->withoutHeader($header);
            } elseif (in_array($key, ['location','content-location'], true)) {
                $location = $this->rewrite($values[0] ?? '', $url);
                $response = $location === null ? $response->withoutHeader($header) : $response->withHeader($header, $location);
            }
        }
        $vary = $response->getHeaderLine('Vary');
        if (preg_match('/(?:^|,)\s*(?:cookie|\*)\s*(?:,|$)/i', $vary) !== 1) {
            $response = $response->withHeader('Vary', $vary === '' ? 'Cookie' : $vary . ', Cookie');
        }
        $directives = [];
        foreach (explode(',', $response->getHeaderLine('Cache-Control')) as $item) {
            $item = trim($item);
            if ($item !== '' && preg_match('/^(?:public|s-maxage)\b/i', $item) !== 1) {
                $directives[] = $item;
            }
        }
        if (array_intersect(['private','no-store'], array_map(strtolower(...), $directives)) === []) {
            $directives[] = 'private';
        }
        return $response->withHeader('Cache-Control', implode(', ', $directives))->withHeader('X-Content-Type-Options', 'nosniff');
    }
    private function rewrite(string $value, string $url): ?string
    {
        if ($value === '' || str_starts_with($value, '//') || preg_match('/[\x00-\x20\x7f\\\\]/', $value) !== 0) {
            return null;
        }
        if (str_starts_with($value, $this->origin . '/')) {
            $value = substr($value, strlen($this->origin));
        } elseif (!str_starts_with($value, '/')) {
            if (preg_match('/^[a-z][a-z0-9+.-]*:/i', $value) !== 0) {
                return null;
            }
            $current = explode('?', substr($url, strlen($this->origin)), 2)[0];
            $value = (str_starts_with($value, '?') || str_starts_with($value, '#') ? $current : substr($current, 0, (int) strrpos($current, '/') + 1)) . $value;
        }
        $target = substr($value, 0, strcspn($value, '?#'));
        if ($target !== $this->path && !str_starts_with($target, $this->path . '/')) {
            return null;
        }
        try {
            self::checkPath($target);
        } catch (\InvalidArgumentException) {
            return null;
        }
        return $this->prefix . substr($value, strlen($this->path));
    }
}

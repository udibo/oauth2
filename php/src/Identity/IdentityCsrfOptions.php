<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Http\Message\ServerRequestInterface;

/** Same-origin protection for browser requests that can change identity state. */
final readonly class IdentityCsrfOptions
{
    /** @var list<string> Exact additional trusted origins. */
    public array $allowedOrigins;
    /**
     * Keep enabled unless the application supplies equivalent protection.
     * @param list<string> $allowedOrigins Additional serialized origins trusted for all identity writes.
     */
    public function __construct(
        /** Enable browser origin checks. */
        public bool $enabled = true,
        array $allowedOrigins = [],
    ) {
        $snapshot = [];
        foreach ($allowedOrigins as $origin) {
            if (self::origin($origin) !== $origin) {
                throw new \InvalidArgumentException('Expected a serialized HTTP origin');
            }
            $snapshot[] = $origin;
        }
        $this->allowedOrigins = $snapshot;
    }
    private static function origin(string $url): ?string
    {
        $parts = parse_url($url);
        if (!is_array($parts) || !isset($parts['scheme'],$parts['host']) || isset($parts['user']) || preg_match('/[\x00-\x20\x7f\\\\]/D', $url) !== 0) {
            return null;
        }
        $scheme = strtolower($parts['scheme']);
        if (!in_array($scheme, ['http','https'], true)) {
            return null;
        }
        $port = $parts['port'] ?? null;
        return $scheme . '://' . strtolower($parts['host']) . ($port === null || $port === ($scheme === 'https' ? 443 : 80) ? '' : ':' . $port);
    }
    /** Check Fetch Metadata first. Older clients fall back to the Origin header. */
    public function accepts(#[\SensitiveParameter] ServerRequestInterface $request): bool
    {
        if (!$this->enabled || in_array($request->getMethod(), ['GET','HEAD','OPTIONS'], true)) {
            return true;
        }
        $site = $request->getHeaderLine('Sec-Fetch-Site');
        $origin = $request->getHeaderLine('Origin');
        if (count($request->getHeader('Origin')) > 1 || count($request->getHeader('Sec-Fetch-Site')) > 1) {
            return false;
        }
        if (in_array($origin, $this->allowedOrigins, true)) {
            return true;
        }
        if ($site !== '') {
            return $site === 'same-origin' || $site === 'none';
        }
        if ($origin === '') {
            return true;
        }
        if (self::origin($origin) !== $origin) {
            return false;
        }
        $own = self::origin((string) $request->getUri());
        return $origin === $own || ($own !== null && str_starts_with($own, 'http://') && $origin === 'https:' . substr($own, 5));
    }
}

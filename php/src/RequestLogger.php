<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

use Psr\Http\Message\{ServerRequestInterface,ResponseInterface,UriInterface};
use Psr\Http\Server\{MiddlewareInterface,RequestHandlerInterface};
use Psr\Log\LoggerInterface;

/** PSR-15 access logging for routes with credentials in query values. Keep secrets out of path segments and parameter names. */
final readonly class RequestLogger implements MiddlewareInterface
{
    /** @var \Closure():int */
    private \Closure $ticks;

    /**
     * Emit one message per handled request, including in-process calls.
     * @param (\Closure():int)|null $monotonicNanoseconds Inject an elapsed-time source for tests.
     */
    public function __construct(private LoggerInterface $logger, ?\Closure $monotonicNanoseconds = null)
    {
        $this->ticks = $monotonicNanoseconds ?? static fn(): int => (int) hrtime(true);
    }

    /** Keep the path and repeated parameter names. Omit credentials, authority, fragment and every query value. */
    public static function redactedRequestTarget(#[\SensitiveParameter] UriInterface $uri): string
    {
        $path = $uri->getPath();
        $path = $path === '' ? '/' : $path;
        if (preg_match('/[\x00-\x20\x7f?#]/', $path) !== 0) {
            return '[redacted]';
        }
        $params = [];
        foreach (Text::form($uri->getQuery()) as [$name]) {
            $params[] = strtr(rawurlencode($name), ['%21' => '!', '%27' => "'", '%28' => '(', '%29' => ')', '%2A' => '*']) . '=[redacted]';
        }
        return $path . ($params === [] ? '' : '?' . implode('&', $params));
    }

    /** Measure elapsed time on the monotonic clock. Exceptions propagate without entering log context. */
    public function process(#[\SensitiveParameter] ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $started = ($this->ticks)();
        $status = 500;
        try {
            $response = $handler->handle($request);
            $status = $response->getStatusCode();
            return $response;
        } finally {
            try {
                $method = $request->getMethod();
                $target = self::redactedRequestTarget($request->getUri());
                $ms = (int) round((($this->ticks)() - $started) / 1000000);
                $this->logger->info(sprintf('--> %s %s %d %dms', preg_match('/^[a-zA-Z-]+$/D', $method) === 1 ? $method : '[redacted]', $target, $status, $ms));
            } catch (\Throwable) {
                // A failed sink must not replace a response or mask a handler exception.
            }
        }
    }
}

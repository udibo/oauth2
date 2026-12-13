<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\{RequestFactoryInterface,StreamFactoryInterface};
use Psr\Log\LoggerInterface;
use Udibo\OAuth2\Client\ClientHttp;
use Udibo\OAuth2\{Secret,Text};

/** Pwned Passwords range lookup. Only a five-character SHA-1 prefix leaves the application. */
final readonly class BreachedPasswordValidator
{
    private ClientHttp $http;
    /**
     * Disable redirects and enforce the timeout in the PSR-18 transport too.
     * Set failOpen to false to reject passwords during an outage.
     * @param null|\Closure(IdentityEvent):void $onEvent
     */
    public function __construct(
        ClientInterface $client,
        RequestFactoryInterface $requests,
        StreamFactoryInterface $streams,
        private int $threshold = 1,
        private bool $failOpen = true,
        int $timeoutMs = 3000,
        private int $maxResponseBytes = 1048576,
        private string $baseUrl = 'https://api.pwnedpasswords.com/range/',
        private ?\Closure $onEvent = null,
        private ?LoggerInterface $logger = null,
    ) {
        if ($maxResponseBytes < 1) {
            throw new \InvalidArgumentException('Invalid range response limit');
        }
        ClientHttp::endpoint($baseUrl);
        $this->http = new ClientHttp($client, $requests, $streams, $timeoutMs);
    }
    /** Supply the first-class callable to PasswordPolicy. Return a message to reject. */
    public function __invoke(#[\SensitiveParameter] Secret $password): ?string
    {
        $reason = 'Range lookup unavailable';
        $digest = strtoupper(sha1($password->expose()));
        try {
            $request = $this->http->request('GET', $this->baseUrl . substr($digest, 0, 5))->withHeader('Add-Padding', 'true');
            $response = $this->http->send($request, $this->maxResponseBytes);
            if (intdiv($response->getStatusCode(), 100) !== 2) {
                $reason = 'Range API responded ' . $response->getStatusCode();
                throw new \RuntimeException($reason);
            }
            $suffix = substr($digest, 5);
            foreach (explode("\n", Text::utf8((string) $response->getBody())) as $line) {
                $parts = explode(':', Text::trim($line), 3);
                if (hash_equals($suffix, $parts[0]) && isset($parts[1]) && self::count(Text::trim($parts[1])) >= $this->threshold) {
                    return 'This password has appeared in a data breach; choose a different one.';
                }
            }
        } catch (\Throwable $error) {
            if ($error instanceof \UnexpectedValueException) {
                $reason = 'Invalid range response or exceeded ' . $this->maxResponseBytes . ' bytes';
            } elseif ($error->getMessage() === 'OAuth HTTP deadline exceeded') {
                $reason = 'Range request timed out';
            }
            try {
                if ($this->onEvent !== null) {
                    ($this->onEvent)(new IdentityEvent(IdentityEventType::PasswordPolicyCheckUnavailable, validator: 'breached_password', failedOpen: $this->failOpen, error: $reason));
                    return $this->failOpen ? null : self::UNAVAILABLE;
                }
            } catch (\Throwable) {
                // Notification failures cannot change the outage policy.
            }
            try {
                $this->logger?->warning($reason);
            } catch (\Throwable) {
                // Never let a broken logger change the configured policy.
            }
            return $this->failOpen ? null : self::UNAVAILABLE;
        }
        return null;
    }
    private const string UNAVAILABLE = "The password couldn't be checked against known breaches; try again.";
    private static function count(string $text): float
    {
        return match (true) {
            $text === 'Infinity' || $text === '+Infinity' => INF,
            $text === '' => 0.0,
            is_numeric($text) => (float) $text,
            preg_match('/^0x[0-9a-f]+$/iD', $text) === 1 => (float) hexdec(substr($text, 2)),
            preg_match('/^0b[01]+$/iD', $text) === 1 => (float) bindec(substr($text, 2)),
            preg_match('/^0o[0-7]+$/iD', $text) === 1 => (float) octdec(substr($text, 2)),
            default => NAN,
        };
    }
}

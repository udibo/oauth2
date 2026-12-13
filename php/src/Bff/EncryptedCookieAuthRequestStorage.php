<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Psr\Clock\ClockInterface;
use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Store\AuthRequestStorageInterface;

/** Bind sign-ins to the initiating browser. An optional shared store holds the verifier and supports atomic single use across workers. */
final readonly class EncryptedCookieAuthRequestStorage implements AuthRequestStorageFactoryInterface
{
    private CookieCipher $cipher;
    /**
     * Without a server store, sign-ins live in a sealed cookie and rely on the issuer for single-use authorization codes.
     * @param Secret|list<Secret> $keys Current key followed by previous keys. Use a distinct application context.
     */
    public function __construct(#[\SensitiveParameter] Secret|array $keys, string $keyContext, private ClockInterface $clock, private ?AuthRequestStorageInterface $storage = null, private int $maxPending = 3, \Random\CryptoSafeEngine $engine = new \Random\Engine\Secure())
    {
        if ($maxPending < 1 || ($storage === null && $maxPending > 3)) {
            throw new \InvalidArgumentException('Use a positive pending request limit, at most three for stateless storage');
        }
        $this->cipher = new CookieCipher($keys, $storage === null ? 'auth-request' : 'bindings', $keyContext, $engine);
    }
    /** Create an independent view for this HTTP request. */
    public function forRequest(#[\SensitiveParameter] string $cookie): BrowserRequestsInterface
    {
        return new BrowserRequests($this->cipher, $this->clock, $this->storage, $this->maxPending, $cookie);
    }
}

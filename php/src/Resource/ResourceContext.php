<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Resource;

use Udibo\OAuth2\{ClientInterface,UserInterface};
use Udibo\OAuth2\Store\TokenReaderInterface;

/**
 * Per-request resource configuration resolved from trusted application data.
 * @template-covariant TClient of ClientInterface
 * @template-covariant TUser of UserInterface
 */
final readonly class ResourceContext
{
    /** @param TokenReaderInterface<TClient,TUser> $reader The reader trusted for this resource. */
    public function __construct(
        /** Token lookup and verification. */
        public TokenReaderInterface $reader,
        /** Fixed external origin used to verify proof URLs. */
        public ?string $origin = null,
    ) {}

    /** @internal */
    public static function checkOrigin(?string $origin): void
    {
        if ($origin === null || preg_match('~^https?://[^/?#@\\\\\x00-\x20\x7f]+$~D', $origin) !== 1 || !is_string(parse_url($origin, PHP_URL_HOST))) {
            throw new \InvalidArgumentException('DPoP requires a fixed public origin');
        }
    }
}

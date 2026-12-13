<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\SealKey;
use Udibo\OAuth2\Secret;

/** @internal Purpose-separated keys. Only the first key seals new cookies. */
final readonly class CookieCipher
{
    /** @var non-empty-list<SealKey> */
    private array $keys;
    /** @param Secret|array<array-key,Secret> $keys */
    public function __construct(#[\SensitiveParameter] Secret|array $keys, string $purpose, string $context, \Random\CryptoSafeEngine $engine)
    {
        $secrets = $keys instanceof Secret ? self::keyList($keys) : $keys;
        $info = "udibo:oauth2:bff:$purpose-cookie:v1:context:$context";
        if (!mb_check_encoding($context, 'UTF-8') || strlen($info) > 1024 || $context === '' || $secrets === [] || !array_is_list($secrets)) {
            throw new \InvalidArgumentException('Supply a cookie key and application context');
        }
        $derived = [];
        foreach ($secrets as $secret) {
            if (strlen($secret->expose()) < 16) {
                throw new \InvalidArgumentException('Cookie secrets require at least 16 bytes');
            }
            $derived[] = new SealKey($secret, $info, new \Random\Randomizer($engine));
        }
        $this->keys = $derived;
    }

    /** @return list<Secret> Keep credential wrappers intact through key rotation. */
    private static function keyList(#[\SensitiveParameter] Secret ...$keys): array
    {
        return array_values($keys);
    }

    public function seal(#[\SensitiveParameter] Secret $document): Secret
    {
        return new Secret($this->keys[0]->seal($document->expose()));
    }

    public function open(#[\SensitiveParameter] string $cookie): ?\stdClass
    {
        if (strlen($cookie) > 3800 || strlen($cookie) < 38) {
            return null;
        }
        foreach ($this->keys as $key) {
            $document = $key->unsealJson($cookie);
            if ($document instanceof \stdClass) {
                return $document;
            }
        }
        return null;
    }
}

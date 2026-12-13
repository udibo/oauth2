<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Protocol configuration for a client. No grant or redirect is allowed by default. */
final readonly class ClientRegistration implements ClientInterface
{
    /** @var list<GrantType|ExtensionGrant> Allowed token grants. */
    public array $grants;

    /** @var list<string> Registered callbacks for authorization. */
    public array $redirectUris;

    /** @var list<string> Exact callback URIs after logout. */
    public array $postLogoutRedirectUris;

    /**
     * Register exact identifiers and optional signing preferences.
     * @param list<GrantType|ExtensionGrant> $grants
     * @param list<string> $redirectUris
     * @param list<string> $postLogoutRedirectUris
     */
    public function __construct(
        /** Unique client identifier. */
        public string $id,
        array $grants = [],
        array $redirectUris = [],
        array $postLogoutRedirectUris = [],
        /** Require proof of possession for token issuance. */
        public bool $dpopBoundAccessTokens = false,
        /** Requested ID token signature algorithm. */
        public ?SigningAlgorithm $idTokenSignedResponseAlg = null,
        /** Requested signed access token algorithm. */
        public ?SigningAlgorithm $accessTokenSignedResponseAlg = null,
        /** Preferred format when using a JWT generator. */
        public ?AccessTokenFormat $accessTokenFormat = null,
    ) {
        if ($id === '') {
            throw new \InvalidArgumentException('Missing client identifier');
        }
        $this->grants = self::copy($grants, GrantType::class, ExtensionGrant::class);
        $this->redirectUris = self::copy($redirectUris);
        $this->postLogoutRedirectUris = self::copy($postLogoutRedirectUris);
    }

    /**
     * Validate dynamic input and sever PHP array element references.
     * @template T
     * @param array<array-key,T> $input
     * @param class-string ...$classes
     * @return list<T>
     */
    private static function copy(array $input, string ...$classes): array
    {
        if (!array_is_list($input)) {
            throw new \InvalidArgumentException('Expected a list');
        }
        $copy = [];
        foreach ($input as $value) {
            if ($classes === [] ? !is_string($value) : !is_object($value) || !in_array($value::class, $classes, true)) {
                throw new \InvalidArgumentException('Invalid client registration entry');
            }
            $copy[] = $value;
        }
        return $copy;
    }

    /** Use this registration directly as the client model. */
    public function registration(): self
    {
        return $this;
    }

    /** Check a parsed grant by its exact wire value. */
    public function allows(GrantType|ExtensionGrant $grant): bool
    {
        foreach ($this->grants as $registered) {
            if ($registered->value === $grant->value) {
                return true;
            }
        }
        return false;
    }
}

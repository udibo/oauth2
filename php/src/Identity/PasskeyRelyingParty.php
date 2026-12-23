<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Browser origins permitted to create and present credentials for a site. */
final readonly class PasskeyRelyingParty
{
    /** @var list<string> Serialized HTTPS origins, or HTTP on localhost. */
    public array $origins;
    /** @var list<string> Top-level origins allowed to embed this site. */
    public array $topOrigins;
    /**
     * @var list<string> Origins on other domains accepted like $origins, such as a customer's own domain.
     * Browsers allow them only when https://{id}/.well-known/webauthn lists them, so publish that document
     * with the same list. Each is a serialized HTTPS origin, or HTTP on localhost or a *.localhost host.
     */
    public array $relatedOrigins;
    /**
     * @param list<string> $origins
     * @param list<string> $topOrigins
     * @param list<string> $relatedOrigins
     */
    public function __construct(
        /** Relying-party domain. */
        public string $id,
        /** Label shown by the passkey manager. */
        public string $name,
        array $origins,
        array $topOrigins = [],
        array $relatedOrigins = [],
    ) {
        if ($id === '' || $origins === []) {
            throw new \InvalidArgumentException('A relying party needs an ID and an origin');
        }
        $this->origins = self::check($origins, strtolower($id), true);
        $this->topOrigins = self::check($topOrigins, null, false);
        $this->relatedOrigins = self::check($relatedOrigins, null, true);
    }
    /** @param list<string> $values
     * @return list<string>
     */
    private static function check(array $values, ?string $domain, bool $secure): array
    {
        $checked = (new IdentityCsrfOptions(allowedOrigins: $values))->allowedOrigins;
        foreach ($checked as $url) {
            $host = (string) parse_url($url, PHP_URL_HOST);
            if (str_starts_with($host, '[')) {
                $binary = inet_pton(substr($host, 1, -1));
                if ($binary === false || '[' . inet_ntop($binary) . ']' !== $host) {
                    throw new \InvalidArgumentException('Expected canonical IPv6');
                }
            } elseif (filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false
                || idn_to_ascii($host, IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES, INTL_IDNA_VARIANT_UTS46) !== $host
                || (preg_match('/(?:^|\.)(?:[0-9]+|0x[0-9a-f]*)\.?$/D', $host) === 1 && filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false)) {
                throw new \InvalidArgumentException('Invalid origin host');
            }
            if ($secure && str_starts_with($url, 'http:') && $host !== 'localhost' && !str_ends_with($host, '.localhost')) {
                throw new \InvalidArgumentException('Invalid relying-party origin');
            }
            if ($domain !== null && $host !== $domain && !str_ends_with($host, '.' . $domain)) {
                throw new \InvalidArgumentException('Invalid relying-party origin');
            }
        }
        return $checked;
    }
}

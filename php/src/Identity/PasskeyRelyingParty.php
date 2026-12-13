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
     * @param list<string> $origins
     * @param list<string> $topOrigins
     */
    public function __construct(
        /** Relying-party domain. */
        public string $id,
        /** Label shown by the passkey manager. */
        public string $name,
        array $origins,
        array $topOrigins = [],
    ) {
        if ($id === '' || $origins === []) {
            throw new \InvalidArgumentException('A relying party needs an ID and an origin');
        }
        $this->origins = self::check($origins, strtolower($id));
        $this->topOrigins = self::check($topOrigins, null);
    }
    /** @param list<string> $values
     * @return list<string>
     */
    private static function check(array $values, ?string $domain): array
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
            if ($domain !== null && ((str_starts_with($url, 'http:') && $host !== 'localhost') || ($host !== $domain && !str_ends_with($host, '.' . $domain)))) {
                throw new \InvalidArgumentException('Invalid relying-party origin');
            }
        }
        return $checked;
    }
}

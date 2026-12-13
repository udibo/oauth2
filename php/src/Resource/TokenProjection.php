<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Resource;

use Udibo\OAuth2\{ActorClaim,ClientInterface,UserInterface,ClientRegistration,Scope,Secret,Token,TokenConfirmation,User};
use Udibo\OAuth2\Store\Database;

/**
 * Map verified claims to application principals. A subject need not denote a user.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
final readonly class TokenProjection
{
    /**
     * @param \Closure(\stdClass):TClient $getClient Resolve a client from validated claims.
     * @param (\Closure(\stdClass):(?TUser))|null $getUser Return null for machine credentials.
     */
    public function __construct(private \Closure $getClient, private ?\Closure $getUser = null) {}

    /**
     * For issuers using client_id as the subject of machine tokens.
     * @return self<ClientRegistration,User>
     */
    public static function standard(): self
    {
        return new self(
            static fn(\stdClass $data): ClientRegistration => new ClientRegistration(is_string($data->client_id) ? $data->client_id : ''),
            static fn(\stdClass $data): ?User => is_string($data->sub ?? null) && $data->sub !== $data->client_id ? new User($data->sub) : null,
        );
    }

    /**
     * @internal
     * @return Token<TClient,TUser>|null
     */
    public function from(#[\SensitiveParameter] string $credential, \stdClass $claims, bool $signed): ?Token
    {
        if (!is_string($claims->client_id ?? null) || $claims->client_id === '' || (isset($claims->sub) && (!is_string($claims->sub) || $claims->sub === ''))) {
            return null;
        }
        $expiry = null;
        if (property_exists($claims, 'exp')) {
            $exp = $claims->exp;
            if ((!is_int($exp) && !is_float($exp)) || !is_finite($exp) || abs($exp) > 8640000000000) {
                return null;
            }
            $expiry = Database::instant((int) floor($exp * 1000));
        }
        $binding = null;
        if (property_exists($claims, 'cnf')) {
            if (!$claims->cnf instanceof \stdClass || !is_string($claims->cnf->jkt ?? null) || $claims->cnf->jkt === '') {
                return null;
            }
            $binding = new TokenConfirmation($claims->cnf->jkt);
        }
        $scope = $claims->scope ?? null;
        if ($signed && ($scope === null || $scope === '')) {
            $scope = $claims->scp ?? null;
            if (is_array($scope)) {
                if (count(array_filter($scope, 'is_string')) !== count($scope)) {
                    return null;
                }
                $scope = implode(' ', array_filter($scope, 'is_string'));
            }
        }
        if ($scope !== null && !is_string($scope)) {
            return null;
        }
        try {
            $parsed = $scope === null || $scope === '' ? null : new Scope($scope);
            $actor = self::actor($claims, 0);
        } catch (\InvalidArgumentException) {
            return null;
        }
        $client = ($this->getClient)(clone $claims);
        $user = $this->getUser === null ? null : ($this->getUser)(clone $claims);
        return new Token(new Secret($credential), $client, $user, $expiry, $parsed, claims: $claims, actor: $actor, confirmation: $binding);
    }

    private static function actor(\stdClass $claims, int $depth): ?ActorClaim
    {
        if (!property_exists($claims, 'act')) {
            return null;
        }
        $act = $claims->act;
        if ($depth >= 8 || !$act instanceof \stdClass || !is_string($act->sub ?? null) || !is_string($act->client_id ?? null)) {
            throw new \InvalidArgumentException('Invalid delegation chain');
        }
        return new ActorClaim($act->sub, $act->client_id, self::actor($act, $depth + 1));
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{AuthorizationCode, ClientInterface, RefreshToken, Token, UserInterface};

/**
 * Authorization codes and issued credentials share one commit point.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @extends TokenStoreInterface<TClient,TUser>
 * @extends CodeRevocationInterface<TClient>
 */
interface AuthorizationCodeTokenStoreInterface extends TokenStoreInterface, CodeRevocationInterface
{
    /**
     * Claim the presented code and save its token, or commit neither change.
     * Use the presented code for both the claim and the token's replay index,
     * even if either record carries a different code. Retain the verifier
     * digest for revokeCode. On refusal or failure before commit leave the
     * code claimable until the grant classifies the result.
     * @param AuthorizationCode<TClient,TUser> $authorizationCode
     * @template T of Token<TClient,TUser>|RefreshToken<TClient,TUser>
     * @param T $token
     * @return Exchanged<T>|Claimed|Refused
     */
    public function exchangeCode(#[\SensitiveParameter] string $code, #[\SensitiveParameter] AuthorizationCode $authorizationCode, #[\SensitiveParameter] Token|RefreshToken $token): Exchanged|Claimed|Refused;
}

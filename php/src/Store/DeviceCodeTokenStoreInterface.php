<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{ClientInterface, DeviceAuthorization, RefreshToken, Token, UserInterface};

/**
 * Atomic device authorization redemption.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 * @extends TokenStoreInterface<TClient,TUser>
 */
interface DeviceCodeTokenStoreInterface extends TokenStoreInterface
{
    /**
     * Claim by presented device code and insert its token in one transaction.
     * The caller verifies the authorization before exchange. A refusal
     * or failure before commit leaves the grant claimable until the
     * caller classifies the outcome as specified by spec/exchange.yaml.
     * @param DeviceAuthorization<TClient,TUser> $authorization
     * @template T of Token<TClient,TUser>|RefreshToken<TClient,TUser>
     * @param T $token
     * @return Exchanged<T>|Claimed|Refused
     */
    public function exchangeDeviceCode(#[\SensitiveParameter] string $deviceCode, #[\SensitiveParameter] DeviceAuthorization $authorization, #[\SensitiveParameter] Token|RefreshToken $token): Exchanged|Claimed|Refused;
}

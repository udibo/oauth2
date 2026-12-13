<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\{ClientInterface, DeviceAuthorization, DeviceAuthorizationKey, Scope, Secret, UserInterface};

/**
 * RFC 8628 issuance, polling and one-time decisions.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
interface DeviceAuthorizationServiceInterface
{
    /** Duration of a newly issued authorization. */
    public function lifetimeSeconds(): int;

    /** Initial delay between polls. */
    public function intervalSeconds(): int;

    /** @param TClient $client Client requesting a device credential. */
    public function generateDeviceCode(ClientInterface $client, ?Scope $scope = null): Secret;

    /** @param TClient $client Client requesting a human-readable code. */
    public function generateUserCode(ClientInterface $client, ?Scope $scope = null): Secret;

    /** @param TClient $client Client whose code expiry is being calculated. */
    public function expiresAt(ClientInterface $client, ?Scope $scope = null): \DateTimeImmutable;

    /**
     * Index one authorization under both codes.
     * @param DeviceAuthorization<TClient,TUser> $authorization
     * @return DeviceAuthorization<TClient,TUser>
     */
    public function save(#[\SensitiveParameter] DeviceAuthorization $authorization): DeviceAuthorization;

    /** @return DeviceAuthorization<TClient,TUser>|null Authorization matching the device code. */
    public function getByDeviceCode(#[\SensitiveParameter] string $deviceCode): ?DeviceAuthorization;

    /** @return DeviceAuthorization<TClient,TUser>|null Authorization matching the user code. */
    public function getByUserCode(#[\SensitiveParameter] string $userCode): ?DeviceAuthorization;

    /**
     * Accept a pending request once. A null scope keeps the requested scope.
     * @param TUser $user
     * @return DeviceAuthorization<TClient,TUser>
     */
    public function approve(#[\SensitiveParameter] DeviceAuthorizationKey $key, UserInterface $user, ?Scope $scope = null): DeviceAuthorization;

    /** @return DeviceAuthorization<TClient,TUser> Newly denied request. Refuse expired or decided requests. */
    public function deny(#[\SensitiveParameter] DeviceAuthorizationKey $key): DeviceAuthorization;

    /** @return DeviceAuthorization<TClient,TUser> Updated authorization with the new poll time and interval. */
    public function updateLastPolled(#[\SensitiveParameter] DeviceAuthorizationKey $key, int $intervalSeconds): DeviceAuthorization;

    /** Claim once by either key and remove both indexes. */
    public function revoke(#[\SensitiveParameter] DeviceAuthorizationKey $key): bool;
}

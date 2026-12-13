<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Udibo\OAuth2\{ClientInterface,ExtensionGrant,GrantType,Scope,UserInterface};

/**
 * Decide whether an approved grant may target the requested audience.
 * @template-contravariant TClient of ClientInterface
 * @template-contravariant TUser of UserInterface
 */
interface ResourcePolicyInterface
{
    /**
     * The effective resource can be inherited from the subject token. A policy may refuse a missing resource.
     * @param TClient $client
     * @param TUser|null $user
     */
    public function acceptedResource(ClientInterface $client, ?UserInterface $user, ?string $resource, ?Scope $scope, GrantType|ExtensionGrant $grantType): bool;
}

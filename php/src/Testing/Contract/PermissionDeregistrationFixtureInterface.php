<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

/** Optional permission lifecycle capability for a tenant test fixture. */
interface PermissionDeregistrationFixtureInterface extends TenantContractFixtureInterface
{
    /** Withdraw a permission key previously made available to a role. */
    public function deregisterPermission(string $key): void;
}

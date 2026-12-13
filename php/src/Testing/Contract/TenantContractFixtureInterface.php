<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use Udibo\OAuth2\Client\{CheckResource,ClientHttp,TokenBundle};

/** Provision an isolated test application and its users for one tenant contract case. */
interface TenantContractFixtureInterface
{
    /** Issuer origin of the test application. */
    public function issuer(): string;
    /** Transport and factories for the fixture, with redirects disabled. */
    public function http(): ClientHttp;
    /** Confidential client registered for code exchange and refresh. */
    public function client(): TenantContractClient;
    /**
     * Return the identifier of a newly seeded person.
     * @param list<string> $permissions
     */
    public function addUser(array $permissions = [], ?string $email = null, bool $emailVerified = true, bool $password = true): string;
    /** Return the identifier of a connected external account. */
    public function linkAccount(string $userId, string $provider, ?string $email): string;
    /** Register an organization and return its ID. */
    public function addOrganization(): string;
    /**
     * Register an accepted membership.
     * @param list<string> $permissions
     */
    public function addMember(string $organizationId, string $userId, array $permissions = []): void;
    /** End the person's membership in this organization. */
    public function removeMember(string $organizationId, string $userId): void;
    /**
     * Define an application role and return its ID.
     * @param list<string> $permissions
     */
    public function addRole(array $permissions): string;
    /**
     * Register a resource type and share the resource with the named subject.
     * @param 'user'|'organization' $subjectType
     * @param list<string> $permissions
     */
    public function grant(CheckResource $resource, string $subjectType, string $subjectId, array $permissions): void;
    /**
     * Complete an authorization code exchange with openid and offline_access.
     * Start a new browser unless sameBrowser continues the preceding session.
     * A null organization leaves the choice to Udibo. Return both credentials.
     */
    public function signIn(string $userId, ?string $organizationId = null, bool $sameBrowser = false): TokenBundle;
    /**
     * Register a service client with only the requested scopes and capabilities.
     * @param list<string> $scopes
     * @param list<'resource_grants.read'> $permissions
     */
    public function addMachineClient(array $scopes, array $permissions = [], bool $confidential = true): TenantContractClient;
    /** Release all resources created by the fixture. */
    public function cleanup(): void;
}

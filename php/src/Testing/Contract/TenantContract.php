<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing\Contract;

use PHPUnit\Framework\Attributes\After;
use PHPUnit\Framework\TestCase;
use Udibo\OAuth2\{BasicAuth,Secret};
use Udibo\OAuth2\Client\{CheckResource,TokenBundle};

/**
 * Test an application's integration with a disposable Udibo fixture.
 * Each PHPUnit method uses a fresh fixture and cleans it up after the assertion.
 * @phpstan-require-extends TestCase
 */
trait TenantContract
{
    private ?TenantContractFixtureInterface $activeTenant = null;
    private ?\stdClass $tenantMetadata = null;

    /** Supply a fresh isolated fixture for one case. */
    abstract protected function tenantFixture(): TenantContractFixtureInterface;

    private function tenant(): TenantContractFixtureInterface
    {
        return $this->activeTenant ??= $this->tenantFixture();
    }

    /** Release seeded accounts even when a case fails. */
    #[After]
    protected function cleanupTenant(): void
    {
        $this->activeTenant?->cleanup();
        $this->activeTenant = null;
        $this->tenantMetadata = null;
    }

    private static function word(mixed $value): string
    {
        self::assertIsString($value);
        self::assertNotSame('', $value);
        return $value;
    }

    private static function record(mixed $value): \stdClass
    {
        self::assertInstanceOf(\stdClass::class, $value);
        return $value;
    }

    /** @return list<\stdClass> */
    private static function rows(mixed $value): array
    {
        self::assertIsArray($value);
        self::assertTrue(array_is_list($value));
        return array_map(self::record(...), $value);
    }

    /** @return list<string> */
    private static function valuesOf(mixed $value, string $field): array
    {
        return array_map(static fn(\stdClass $row): string => self::word($row->{$field}), self::rows($value));
    }

    /** @return array<array-key,mixed> */
    private static function sortedResults(mixed $results): array
    {
        $entries = (array) self::record($results);
        ksort($entries, SORT_STRING);
        return $entries;
    }

    private function endpoint(string $name): string
    {
        $t = $this->tenant();
        $http = $t->http();
        $this->tenantMetadata ??= $http->json($http->request('GET', $t->issuer() . '/.well-known/oauth-authorization-server'));
        $url = self::word($this->tenantMetadata->{$name . '_endpoint'});
        self::assertStringStartsWith($t->issuer() . '/', $url);
        return $url;
    }

    /** @param array<string,string> $fields */
    private function formCall(string $name, #[\SensitiveParameter]array $fields, ?TenantContractClient $client = null, int $status = 200): \stdClass
    {
        $t = $this->tenant();
        $client ??= $t->client();
        if ($client->secret === null) {
            $fields['client_id'] = $client->id;
        }
        $http = $t->http();
        $request = $http->request('POST', $this->endpoint($name), http_build_query($fields));
        if ($client->secret !== null) {
            $basic = new BasicAuth($client->id, $client->secret);
            $request = $request->withHeader('Authorization', $basic->encode()->expose());
        }
        $response = $http->send($request, 65536);
        self::assertSame($status, $response->getStatusCode(), $name);
        $body = (string) $response->getBody();
        return $body === '' ? new \stdClass() : self::record(json_decode($body, flags: JSON_THROW_ON_ERROR));
    }

    /** @param array<string,mixed>|null $body */
    private function api(#[\SensitiveParameter]?Secret $access, string $path, string $method = 'GET', ?array $body = null, int $status = 200, bool $private = false, bool $list = false): \stdClass
    {
        $t = $this->tenant();
        $http = $t->http();
        $request = $http->request($method, $t->issuer() . '/api/' . $path, $body === null ? null : json_encode((object) $body, JSON_THROW_ON_ERROR));
        if ($body !== null) {
            $request = $request->withHeader('Content-Type', 'application/json');
        }
        if ($access !== null) {
            $request = $request->withHeader('Authorization', 'Bearer ' . $access->expose());
        }
        $response = $http->send($request, 1048576);
        self::assertSame($status, $response->getStatusCode(), $method . ' ' . $path);
        if ($private) {
            self::assertStringContainsString('no-store', $response->getHeaderLine('Cache-Control'));
        }
        $text = (string) $response->getBody();
        $data = $text === '' ? new \stdClass() : json_decode($text, flags: JSON_THROW_ON_ERROR);
        if ($list) {
            return (object) ['items' => self::rows($data)];
        }
        return self::record($data);
    }

    private function inspect(#[\SensitiveParameter]Secret $access, ?TenantContractClient $client = null): \stdClass
    {
        return $this->formCall('introspection', ['token' => $access->expose()], $client);
    }

    private function rotate(#[\SensitiveParameter]TokenBundle $tokens): Secret
    {
        self::assertNotNull($tokens->refreshToken);
        $result = $this->formCall('token', ['grant_type' => 'refresh_token','refresh_token' => $tokens->refreshToken->expose()]);
        return new Secret(self::word($result->access_token));
    }

    private function person(?string $email = null, bool $password = true, bool $verified = true): Secret
    {
        $t = $this->tenant();
        return $t->signIn($t->addUser([], $email, $verified, $password))->accessToken;
    }

    /** @return array{string,string,string} */
    private function memberships(): array
    {
        $t = $this->tenant();
        $user = $t->addUser(['contract:tenant']);
        $home = $t->addOrganization();
        $other = $t->addOrganization();
        $t->addMember($home, $user, ['contract:home']);
        $t->addMember($other, $user, ['contract:other']);
        return [$user,$home,$other];
    }

    /** @param list<string> $permissions */
    private function decisions(#[\SensitiveParameter]Secret $access, array $permissions, ?string $org = null, int $status = 200): \stdClass
    {
        $body = ['permissions' => $permissions];
        if ($org !== null) {
            $body['resource'] = new CheckResource('organization', $org);
        }
        return $this->api($access, 'check', 'POST', $body, $status);
    }

    private static function email(): string
    {
        return 'test-' . bin2hex(random_bytes(8)) . '@example.com';
    }

    private function createOrg(#[\SensitiveParameter]Secret $access, ?string $slug = null, int $status = 201): \stdClass
    {
        return $this->api($access, 'organizations', 'POST', ['slug' => $slug ?? 'org-' . bin2hex(random_bytes(8)),'name' => 'Example'], $status);
    }

    private function invite(#[\SensitiveParameter]Secret $access, string $org, string $email, string $role = 'member', int $status = 201, ?string $returnTo = null): \stdClass
    {
        $body = compact('email', 'role');
        if ($returnTo !== null) {
            $body['return_to'] = $returnTo;
        }
        return $this->api($access, "organizations/$org/invitations", 'POST', $body, $status);
    }

    private function accept(#[\SensitiveParameter]Secret $access, string $id): \stdClass
    {
        return $this->api($access, "organizations/offers/$id/accept", 'POST');
    }

    /** @return array{Secret,string,string} */
    private function join(#[\SensitiveParameter]Secret $owner, string $org, string $role = 'member'): array
    {
        $email = self::email();
        $id = $this->tenant()->addUser([], $email);
        $access = $this->tenant()->signIn($id)->accessToken;
        $offer = $this->invite($owner, $org, $email, $role);
        $reply = $this->accept($access, self::word(self::record($offer->membership)->id));
        self::assertSame('accepted', $reply->status);
        return [$access,$id,$email];
    }

    /** @return array{Secret,string} */
    private function owned(): array
    {
        $owner = $this->person();
        return [$owner,self::word($this->createOrg($owner)->id)];
    }

    /** @return list<string> */
    private function roleIds(#[\SensitiveParameter]Secret $owner, string $org, string $query = ''): array
    {
        $roles = self::rows($this->api($owner, "organizations/$org/member-roles" . $query, list: true)->items);
        $ids = [];
        foreach ($roles as $role) {
            if (isset($role->id)) {
                $ids[] = self::word($role->id);
            }
        }
        return $ids;
    }

    private function grantRole(#[\SensitiveParameter]Secret $owner, string $org, string $user, string $role, int $status = 201): \stdClass
    {
        return $this->api($owner, "organizations/$org/members/$user/roles", 'POST', ['roleId' => $role], $status);
    }

    private function machine(bool $permission = true, ?string $scope = 'identity:organizations:read', ?TenantContractClient $app = null): Secret
    {
        $app ??= $this->tenant()->addMachineClient(['identity:organizations:read'], $permission ? ['resource_grants.read'] : []);
        $fields = ['grant_type' => 'client_credentials'];
        if ($scope !== null) {
            $fields['scope'] = $scope;
        }
        return new Secret(self::word($this->formCall('token', $fields, $app)->access_token));
    }

    private function sessionId(#[\SensitiveParameter]Secret $access): string
    {
        $sessions = self::rows($this->api($access, 'account/sessions')->sessions);
        self::assertTrue($sessions[0]->current);
        return self::word($sessions[0]->id);
    }

    private static function unknownId(): string
    {
        return sprintf('%s-%s-4%s-8%s-%s', bin2hex(random_bytes(4)), bin2hex(random_bytes(2)), substr(bin2hex(random_bytes(2)), 1), substr(bin2hex(random_bytes(2)), 1), bin2hex(random_bytes(6)));
    }

    /** Introspection reports tenant permissions without an organization. */
    public function testTenantIntrospectionReportsTenantPermissionsWithoutAnOrganization(): void
    {
        $t = $this->tenant();
        [$u] = $this->memberships();
        $a = $this->inspect($t->signIn($u)->accessToken);
        self::assertTrue($a->active);
        self::assertSame($u, $a->sub);
        self::assertSame(['contract:tenant'], $a->permissions);
        self::assertFalse(isset($a->org_id));
    }

    /** Introspection picks the only organization. */
    public function testTenantIntrospectionPicksTheOnlyOrganization(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $org = $t->addOrganization();
        $t->addMember($org, $u, ['contract:home']);
        $a = $this->inspect($t->signIn($u)->accessToken);
        self::assertSame($org, $a->org_id);
        self::assertSame(['contract:home'], $a->permissions);
    }

    /** Introspection adds the picked organization only. */
    public function testTenantIntrospectionAddsThePickedOrganizationOnly(): void
    {
        $t = $this->tenant();
        [$u,$org] = $this->memberships();
        $a = $this->inspect($t->signIn($u, $org)->accessToken);
        self::assertSame($org, $a->org_id);
        self::assertEqualsCanonicalizing(['contract:home','contract:tenant'], $a->permissions);
    }

    /** Introspection keeps a refreshed credential in its organization. */
    public function testTenantIntrospectionKeepsARefreshedCredentialInItsOrganization(): void
    {
        $t = $this->tenant();
        [$u,$org] = $this->memberships();
        $login = $t->signIn($u, $org);
        $t->signIn($u);
        $a = $this->inspect($this->rotate($login));
        self::assertSame($org, $a->org_id);
        self::assertEqualsCanonicalizing(['contract:home','contract:tenant'], $a->permissions);
    }

    /** Introspection drops an organization once the membership ends. */
    public function testTenantIntrospectionDropsAnOrganizationOnceTheMembershipEnds(): void
    {
        $t = $this->tenant();
        [$u,$org] = $this->memberships();
        $token = $t->signIn($u, $org)->accessToken;
        $t->removeMember($org, $u);
        $a = $this->inspect($token);
        self::assertTrue($a->active);
        self::assertFalse(isset($a->org_id));
        self::assertSame(['contract:tenant'], $a->permissions);
    }

    /** Memberships lists the callers organizations. */
    public function testTenantMembershipsListsTheCallersOrganizations(): void
    {
        $t = $this->tenant();
        [$u,$org,$other] = $this->memberships();
        $t->addOrganization();
        $data = $this->api($t->signIn($u)->accessToken, 'memberships');
        self::assertEqualsCanonicalizing([$org,$other], self::valuesOf($data->memberships, 'org_id'));
        foreach (self::rows($data->memberships) as $member) {
            self::assertSame(['member'], $member->roles);
            self::word($member->org_slug);
        }
    }

    /** Memberships refuses no bearer token. */
    public function testTenantMembershipsRefusesNoBearerToken(): void
    {
        $this->api(null, 'memberships', status: 401);
    }

    /** Check answers the credentials organization. */
    public function testTenantCheckAnswersTheCredentialsOrganization(): void
    {
        $t = $this->tenant();
        [$u,$org] = $this->memberships();
        $r = $this->decisions($t->signIn($u, $org)->accessToken, ['contract:home','contract:other']);
        self::assertSame($u, $r->subject);
        self::assertSame($org, self::record($r->resource)->id);
        self::assertSame(['contract:home' => true,'contract:other' => false], self::sortedResults($r->results));
    }

    /** Check answers tenant scope without an organization. */
    public function testTenantCheckAnswersTenantScopeWithoutAnOrganization(): void
    {
        $t = $this->tenant();
        [$u] = $this->memberships();
        $r = $this->decisions($t->signIn($u)->accessToken, ['contract:home','contract:tenant']);
        self::assertNull($r->resource);
        self::assertSame(['contract:home' => false,'contract:tenant' => true], self::sortedResults($r->results));
    }

    /** Check answers another organization the caller belongs to. */
    public function testTenantCheckAnswersAnotherOrganizationTheCallerBelongsTo(): void
    {
        $t = $this->tenant();
        [$u,$org,$other] = $this->memberships();
        $r = $this->decisions($t->signIn($u, $org)->accessToken, ['contract:home','contract:other'], $other);
        self::assertSame($other, self::record($r->resource)->id);
        self::assertSame(['contract:home' => false,'contract:other' => true], self::sortedResults($r->results));
    }

    /** Check answers an unjoined organization from tenant permissions. */
    public function testTenantCheckAnswersAnUnjoinedOrganizationFromTenantPermissions(): void
    {
        $t = $this->tenant();
        [$u,$org] = $this->memberships();
        $r = $this->decisions($t->signIn($u, $org)->accessToken, ['contract:home','contract:tenant'], $t->addOrganization());
        self::assertSame(['contract:home' => false,'contract:tenant' => true], self::sortedResults($r->results));
    }

    /** Check answers an unknown organization as not found. */
    public function testTenantCheckAnswersAnUnknownOrganizationAsNotFound(): void
    {
        $this->decisions($this->person(), ['contract:home'], self::unknownId(), 404);
    }

    /** Check answers a resource from person and organization grants. */
    public function testTenantCheckAnswersAResourceFromPersonAndOrganizationGrants(): void
    {
        $t = $this->tenant();
        [$u,$org] = $this->memberships();
        $res = new CheckResource('contract_document', self::unknownId());
        $t->grant($res, 'user', $u, ['contract:direct']);
        $t->grant($res, 'organization', $org, ['contract:shared']);
        $r = $this->api($t->signIn($u)->accessToken, 'check', 'POST', ['permissions' => ['contract:direct','contract:shared'],'resource' => $res]);
        self::assertSame(['contract:direct' => true,'contract:shared' => true], self::sortedResults($r->results));
    }

    /** Check leaves organization permissions out of a resource. */
    public function testTenantCheckLeavesOrganizationPermissionsOutOfAResource(): void
    {
        $t = $this->tenant();
        [$u,$org] = $this->memberships();
        $res = new CheckResource('contract_document', self::unknownId());
        $t->grant($res, 'organization', $org, ['contract:shared']);
        $r = $this->api($t->signIn($u, $org)->accessToken, 'check', 'POST', ['permissions' => 'contract:home','resource' => $res]);
        self::assertFalse(self::record($r->results)->{'contract:home'});
    }

    /** Check refuses an unregistered resource type. */
    public function testTenantCheckRefusesAnUnregisteredResourceType(): void
    {
        $this->api($this->person(), 'check', 'POST', ['permissions' => 'contract:read','resource' => new CheckResource('unknown_type', 'x')], 400);
    }

    /** Check refuses no bearer token. */
    public function testTenantCheckRefusesNoBearerToken(): void
    {
        $this->api(null, 'check', 'POST', ['permissions' => 'contract:read'], 401);
    }

    /** Check batch answers each candidate. */
    public function testTenantCheckBatchAnswersEachCandidate(): void
    {
        $t = $this->tenant();
        [$u,$org] = $this->memberships();
        $shared = self::unknownId();
        $t->grant(new CheckResource('contract_document', $shared), 'organization', $org, ['contract:read']);
        $r = $this->api($t->signIn($u)->accessToken, 'check/batch', 'POST', ['permissions' => 'contract:read','resource' => ['type' => 'contract_document','ids' => [$shared,'missing']]]);
        $results = self::record($r->results);
        self::assertTrue(self::record($results->{$shared})->{'contract:read'});
        self::assertFalse(self::record($results->missing)->{'contract:read'});
    }

    /** Check batch refuses more than a hundred candidates. */
    public function testTenantCheckBatchRefusesMoreThanAHundredCandidates(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $t->grant(new CheckResource('contract_document', self::unknownId()), 'user', $u, ['contract:read']);
        $this->api($t->signIn($u)->accessToken, 'check/batch', 'POST', ['permissions' => 'contract:read','resource' => ['type' => 'contract_document','ids' => array_map(strval(...), range(1, 101))]], 400);
    }

    /** Organizations creates one its creator owns. */
    public function testTenantOrganizationsCreatesOneItsCreatorOwns(): void
    {
        [$owner,$org] = $this->owned();
        self::assertContains($org, self::valuesOf($this->api($owner, 'organizations')->data, 'id'));
        self::assertSame(['owner'], self::valuesOf($this->api($owner, "organizations/$org/members")->data, 'role'));
    }

    /** Organizations refuse a taken slug. */
    public function testTenantOrganizationsRefuseATakenSlug(): void
    {
        $owner = $this->person();
        $org = $this->createOrg($owner);
        $this->createOrg($owner, self::word($org->slug), 409);
    }

    /** Organizations refuse a malformed slug. */
    public function testTenantOrganizationsRefuseAMalformedSlug(): void
    {
        $this->createOrg($this->person(), 'Wrong--Slug', 400);
    }

    /** Organizations let any member read uncached. */
    public function testTenantOrganizationsLetAnyMemberReadUncached(): void
    {
        [$owner,$org] = $this->owned();
        [$member] = $this->join($owner, $org);
        self::assertSame($org, $this->api($member, "organizations/$org", private: true)->id);
        self::assertCount(2, self::rows($this->api($member, "organizations/$org/members", private: true)->data));
    }

    /** Organizations answer strangers and unknown ids alike. */
    public function testTenantOrganizationsAnswerStrangersAndUnknownIdsAlike(): void
    {
        [,$org] = $this->owned();
        $other = $this->person();
        foreach ([$org,self::unknownId(),'malformed'] as $id) {
            $this->api($other, "organizations/$id", status: 404);
        }
    }

    /** Organizations let managers rename. */
    public function testTenantOrganizationsLetManagersRename(): void
    {
        [$owner,$org] = $this->owned();
        [$admin] = $this->join($owner, $org, 'admin');
        [$member] = $this->join($owner, $org);
        foreach ([$owner,$admin] as $actor) {
            self::assertSame('New', $this->api($actor, "organizations/$org", 'PATCH', ['name' => 'New'])->name);
        }
        $this->api($member, "organizations/$org", 'PATCH', ['name' => 'No'], 404);
        self::assertSame('New', $this->api($owner, "organizations/$org")->name);
    }

    /** Organizations list member tiers to managers. */
    public function testTenantOrganizationsListMemberTiersToManagers(): void
    {
        [$owner,$org] = $this->owned();
        [$member] = $this->join($owner, $org);
        $path = "organizations/$org/member-roles";
        $slugs = self::valuesOf($this->api($owner, $path, list: true)->items, 'slug');
        foreach (['owner','admin','member'] as $slug) {
            self::assertContains($slug, $slugs);
        }
        $this->api($member, $path, status: 404);
    }

    /** Organizations offer a pending membership. */
    public function testTenantOrganizationsOfferAPendingMembership(): void
    {
        [$owner,$org] = $this->owned();
        $email = self::email();
        $token = $this->person($email);
        $offer = $this->invite($owner, $org, $email);
        self::assertSame('membership', $offer->status);
        $id = self::word(self::record($offer->membership)->id);
        $this->api($token, "organizations/$org", status: 404);
        self::assertContains($id, self::valuesOf($this->api($token, 'organizations/offers')->offers, 'id'));
        self::assertSame('accepted', $this->accept($token, $id)->status);
        $this->api($token, "organizations/$org");
    }

    /** Organizations answer an unacceptable offer as invalid. */
    public function testTenantOrganizationsAnswerAnUnacceptableOfferAsInvalid(): void
    {
        [$owner,$org] = $this->owned();
        $email = self::email();
        $token = $this->person($email);
        $id = self::word(self::record($this->invite($owner, $org, $email)->membership)->id);
        self::assertSame('invalid', $this->accept($this->person(), $id)->status);
        self::assertSame('accepted', $this->accept($token, $id)->status);
        self::assertSame('invalid', $this->accept($token, $id)->status);
    }

    /** Organizations refuse a second offer. */
    public function testTenantOrganizationsRefuseASecondOffer(): void
    {
        [$owner,$org] = $this->owned();
        $email = self::email();
        $token = $this->person($email);
        $offer = $this->invite($owner, $org, $email);
        $this->invite($owner, $org, $email, status: 409);
        $this->accept($token, self::word(self::record($offer->membership)->id));
        $this->invite($owner, $org, $email, status: 409);
    }

    /** Organizations keep the owner tier to owners. */
    public function testTenantOrganizationsKeepTheOwnerTierToOwners(): void
    {
        [$owner,$org] = $this->owned();
        [$admin] = $this->join($owner, $org, 'admin');
        $this->invite($admin, $org, self::email(), 'owner', 403);
        $uid = self::word($this->inspect($owner)->sub);
        $this->api($admin, "organizations/$org/members/$uid/owner", 'DELETE', status: 403);
    }

    /** Organizations refuse a plain member as a stranger. */
    public function testTenantOrganizationsRefuseAPlainMemberAsAStranger(): void
    {
        [$owner,$org] = $this->owned();
        [$member] = $this->join($owner, $org);
        foreach ([$member,$this->person()] as $who) {
            $this->api($who, "organizations/$org/invitations", status: 404);
            $this->api($who, "organizations/$org", 'DELETE', status: 404);
            $this->api($who, "organizations/$org", 'PATCH', ['name' => 'Hidden'], 404);
        }
        self::assertSame('Example', $this->api($owner, "organizations/$org")->name);
    }

    /** Organizations keep manager actions to the named organization. */
    public function testTenantOrganizationsKeepManagerActionsToTheNamedOrganization(): void
    {
        [$owner,$org] = $this->owned();
        [$admin] = $this->join($owner, $org, 'admin');
        $other = self::word($this->createOrg($owner)->id);
        $this->api($admin, "organizations/$other", 'PATCH', ['name' => 'No'], 404);
        $this->invite($admin, $other, self::email(), status: 404);
    }

    /** Organizations refuse an invitation from a plain member. */
    public function testTenantOrganizationsRefuseAnInvitationFromAPlainMember(): void
    {
        [$owner,$org] = $this->owned();
        [$member] = $this->join($owner, $org);
        foreach ([$member,$this->person()] as $who) {
            $this->invite($who, $org, self::email(), status: 404);
        }
    }

    /** Organizations refuse an undefined role. */
    public function testTenantOrganizationsRefuseAnUndefinedRole(): void
    {
        [$owner,$org] = $this->owned();
        $this->invite($owner, $org, self::email(), 'contract-undefined-role', 400);
    }

    /** Organizations refuse an unregistered return to. */
    public function testTenantOrganizationsRefuseAnUnregisteredReturnTo(): void
    {
        [$owner,$org] = $this->owned();
        $this->invite($owner, $org, self::email(), status: 400, returnTo: 'https://unregistered.example/welcome');
    }

    /** Organizations invite an address without an account. */
    public function testTenantOrganizationsInviteAnAddressWithoutAnAccount(): void
    {
        [$owner,$org] = $this->owned();
        $email = self::email();
        $offer = $this->invite($owner, $org, strtoupper($email));
        self::assertSame('invitation', $offer->status);
        $inv = self::record($offer->invitation);
        self::assertSame($email, $inv->email);
        $token = $this->person($email);
        self::assertSame('accepted', $this->accept($token, self::word($inv->id))->status);
        $this->api($token, "organizations/$org");
    }

    /** Organizations hide an invitation from an unverified holder. */
    public function testTenantOrganizationsHideAnInvitationFromAnUnverifiedHolder(): void
    {
        [$owner,$org] = $this->owned();
        $email = self::email();
        $inv = self::record($this->invite($owner, $org, $email)->invitation);
        $token = $this->person($email, verified: false);
        $r = $this->api($token, 'organizations/offers');
        self::assertSame($email, $r->unverifiedEmail);
        self::assertNotContains($inv->id, self::valuesOf($r->offers, 'id'));
        self::assertSame('wrong-account', $this->accept($token, self::word($inv->id))->status);
    }

    /** Organizations convert an invitation only for its address. */
    public function testTenantOrganizationsConvertAnInvitationOnlyForItsAddress(): void
    {
        [$owner,$org] = $this->owned();
        $email = self::email();
        $id = self::word(self::record($this->invite($owner, $org, $email)->invitation)->id);
        self::assertSame('wrong-account', $this->accept($this->person(self::email()), $id)->status);
        self::assertSame('accepted', $this->accept($this->person($email), $id)->status);
    }

    /** Organizations withdraw an invitation. */
    public function testTenantOrganizationsWithdrawAnInvitation(): void
    {
        [$owner,$org] = $this->owned();
        $email = self::email();
        $id = self::word(self::record($this->invite($owner, $org, $email)->invitation)->id);
        $this->api($owner, "organizations/$org/invitations/$id", 'DELETE', status: 204);
        self::assertSame('invalid', $this->accept($this->person($email), $id)->status);
    }

    /** Organizations end access when a tier is revoked. */
    public function testTenantOrganizationsEndAccessWhenATierIsRevoked(): void
    {
        [$owner,$org] = $this->owned();
        [$member,$uid] = $this->join($owner, $org);
        $this->api($owner, "organizations/$org/members/$uid/member", 'DELETE', status: 204);
        $this->api($member, "organizations/$org", status: 404);
    }

    /** Organizations never lose their last owner. */
    public function testTenantOrganizationsNeverLoseTheirLastOwner(): void
    {
        [$owner,$org] = $this->owned();
        $uid = self::word($this->inspect($owner)->sub);
        $this->api($owner, "organizations/$org/members/$uid/owner", 'DELETE', status: 409);
        $this->api($owner, "organizations/$org");
    }

    /** Organizations delete for the owner alone. */
    public function testTenantOrganizationsDeleteForTheOwnerAlone(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        [$admin] = $this->join($owner, $org, 'admin');
        $this->api($admin, "organizations/$org", 'DELETE', status: 403);
        $this->api($owner, "organizations/$org", 'DELETE', status: 204);
        $this->api($owner, "organizations/$org", status: 404);
        $held = self::word($this->createOrg($owner)->id);
        $t->grant(new CheckResource('contract_document', self::unknownId()), 'organization', $held, ['contract:read']);
        $this->api($owner, "organizations/$held", 'DELETE', status: 409);
    }

    /** Organizations refuse no bearer token. */
    public function testTenantOrganizationsRefuseNoBearerToken(): void
    {
        $this->api(null, 'organizations', status: 401);
    }

    /** Member roles list every role unfiltered. */
    public function testTenantMemberRolesListEveryRoleUnfiltered(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        $role = $t->addRole(['contract:a']);
        self::assertContains($role, $this->roleIds($owner, $org));
    }

    /** Member roles narrow to a products keys. */
    public function testTenantMemberRolesNarrowToAProductsKeys(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        $a = $t->addRole(['contract:a']);
        $b = $t->addRole(['contract:b']);
        $both = $t->addRole(['contract:a','contract:b']);
        foreach ([[$a,$b,'a'],[$b,$a,'b']] as [$yes,$no,$name]) {
            $ids = $this->roleIds($owner, $org, '?permission=contract:' . $name);
            self::assertContains($yes, $ids);
            self::assertContains($both, $ids);
            self::assertNotContains($no, $ids);
        }
    }

    /** Member roles match nothing for unknown or joined keys. */
    public function testTenantMemberRolesMatchNothingForUnknownOrJoinedKeys(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        $role = $t->addRole(['contract:a','contract:b']);
        foreach (['nobody','contract:a,contract:b'] as $key) {
            self::assertNotContains($role, $this->roleIds($owner, $org, '?permission=' . urlencode($key)));
        }
    }

    /** Member roles stop matching a deregistered key. */
    public function testTenantMemberRolesStopMatchingADeregisteredKey(): void
    {
        $t = $this->tenant();
        if (!$t instanceof PermissionDeregistrationFixtureInterface) {
            self::markTestSkipped('Fixture cannot deregister permission keys');
        }
        [$owner,$org] = $this->owned();
        $key = 'contract:old-' . bin2hex(random_bytes(6));
        $role = $t->addRole([$key,'contract:b']);
        self::assertContains($role, $this->roleIds($owner, $org, '?permission=' . $key));
        $t->deregisterPermission($key);
        self::assertNotContains($role, $this->roleIds($owner, $org, '?permission=' . $key));
        self::assertContains($role, $this->roleIds($owner, $org, '?permission=contract:b'));
    }

    /** Member roles refuse an empty key. */
    public function testTenantMemberRolesRefuseAnEmptyKey(): void
    {
        [$owner,$org] = $this->owned();
        foreach (['permission','permission=','permission=a&permission='] as $query) {
            $r = $this->api($owner, "organizations/$org/member-roles?$query", status: 400);
            self::assertSame('Name a permission key in every permission parameter', self::record($r->fieldErrors)->permission);
        }
    }

    /** Member roles bound the key count. */
    public function testTenantMemberRolesBoundTheKeyCount(): void
    {
        [$owner,$org] = $this->owned();
        $q = implode('&', array_map(static fn(int $i): string => 'permission=k' . $i, range(1, 500)));
        self::assertSame([], $this->roleIds($owner, $org, '?' . $q));
        foreach (['','k501'] as $extra) {
            $r = $this->api($owner, "organizations/$org/member-roles?permission=$extra&$q", status: 400);
            self::assertSame('Name at most 500 permission keys, as many as a tenant may register', self::record($r->fieldErrors)->permission);
        }
    }

    /** Member roles refuse a plain member before the keys. */
    public function testTenantMemberRolesRefuseAPlainMemberBeforeTheKeys(): void
    {
        [$owner,$org] = $this->owned();
        [$member] = $this->join($owner, $org);
        foreach (['','?permission=','?permission=a'] as $query) {
            $this->api($member, "organizations/$org/member-roles$query", status: 404);
        }
    }

    /** App roles are listed by id. */
    public function testTenantAppRolesAreListedById(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        $id = $t->addRole(['contract:read']);
        $roles = self::rows($this->api($owner, "organizations/$org/member-roles", list: true)->items);
        self::assertContains($id, array_column($roles, 'id'));
        foreach ($roles as $role) {
            if (in_array($role->slug, ['owner','admin','member'], true)) {
                self::assertFalse(property_exists($role, 'id'));
            }
        }
    }

    /** App roles count inside the organization only. */
    public function testTenantAppRolesCountInsideTheOrganizationOnly(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        [$member,$uid] = $this->join($owner, $org);
        $role = $t->addRole(['contract:access']);
        $r = $this->grantRole($owner, $org, $uid, $role);
        self::assertTrue($r->created);
        self::assertSame($org, $r->scopeId);
        self::assertSame($uid, $r->subjectId);
        $again = $this->grantRole($owner, $org, $uid, $role);
        self::assertFalse($again->created);
        self::assertSame($r->id, $again->id);
        $other = $t->addOrganization();
        foreach ([[$org,true],[$other,false]] as [$target,$expected]) {
            $answer = $this->decisions($member, ['contract:access'], $target);
            self::assertSame($expected, self::record($answer->results)->{'contract:access'});
        }
    }

    /** App roles revoke. */
    public function testTenantAppRolesRevoke(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        [$member,$uid] = $this->join($owner, $org);
        $role = $t->addRole(['contract:read']);
        $this->grantRole($owner, $org, $uid, $role);
        $path = "organizations/$org/members/$uid/roles";
        self::assertContains($role, self::valuesOf($this->api($owner, $path, list: true)->items, 'id'));
        $this->api($owner, "$path/$role", 'DELETE', status: 204);
        $this->api($owner, "$path/$role", 'DELETE', status: 404);
        self::assertFalse(self::record($this->decisions($member, ['contract:read'], $org)->results)->{'contract:read'});
    }

    /** App roles refuse members and strangers as unknown. */
    public function testTenantAppRolesRefuseMembersAndStrangersAsUnknown(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        [$member,$uid] = $this->join($owner, $org);
        $role = $t->addRole(['contract:read']);
        $path = "organizations/$org/members/$uid/roles";
        foreach ([$member,$this->person()] as $who) {
            $this->api($who, $path, status: 404);
            $this->grantRole($who, $org, $uid, $role, 404);
            $this->api($who, "$path/$role", 'DELETE', status: 404);
        }
        self::assertSame([], $this->api($owner, $path, list: true)->items);
    }

    /** App roles answer non members alike. */
    public function testTenantAppRolesAnswerNonMembersAlike(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        $email = self::email();
        $pending = $t->addUser([], $email);
        $this->invite($owner, $org, $email);
        $role = $t->addRole(['contract:read']);
        foreach ([$pending,$t->addUser([]),self::unknownId()] as $user) {
            $this->grantRole($owner, $org, $user, $role, 404);
            $this->api($owner, "organizations/$org/members/$user/roles", status: 404);
        }
    }

    /** App roles refuse unknown and unnamed roles. */
    public function testTenantAppRolesRefuseUnknownAndUnnamedRoles(): void
    {
        [$owner,$org] = $this->owned();
        [,$uid] = $this->join($owner, $org);
        $this->grantRole($owner, $org, $uid, self::unknownId(), 404);
        $this->api($owner, "organizations/$org/members/$uid/roles", 'POST', [], 400);
    }

    /** App roles refuse revoking an unheld built in role. */
    public function testTenantAppRolesRefuseRevokingAnUnheldBuiltInRole(): void
    {
        [$owner,$org] = $this->owned();
        [,$uid] = $this->join($owner, $org);
        foreach (['owner','admin','member','support','other'] as $role) {
            $this->api($owner, "organizations/$org/members/$uid/roles/$role", 'DELETE', status: $role === 'other' ? 404 : 403);
        }
    }

    /** App roles end with the last membership. */
    public function testTenantAppRolesEndWithTheLastMembership(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        [$member,$uid,$email] = $this->join($owner, $org);
        $role = $t->addRole(['contract:read']);
        $this->grantRole($owner, $org, $uid, $role);
        $pending = $this->invite($owner, $org, $email, 'admin');
        $this->api($owner, "organizations/$org/members/$uid/member", 'DELETE', status: 204);
        self::assertSame('invalid', $this->accept($member, self::word(self::record($pending->membership)->id))->status);
        $again = $this->invite($owner, $org, $email);
        $this->accept($member, self::word(self::record($again->membership)->id));
        self::assertSame([], $this->api($owner, "organizations/$org/members/$uid/roles", list: true)->items);
    }

    /** App roles keep revokes to the named person and organization. */
    public function testTenantAppRolesKeepRevokesToTheNamedPersonAndOrganization(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        [,$uid] = $this->join($owner, $org);
        [,$other] = $this->join($owner, $org);
        $second = self::word($this->createOrg($owner)->id);
        $t->addMember($second, $uid);
        $role = $t->addRole(['contract:read']);
        foreach ([[$org,$uid],[$org,$other],[$second,$uid]] as [$id,$user]) {
            $this->grantRole($owner, $id, $user, $role);
        }
        $this->api($owner, "organizations/$org/members/$uid/roles/$role", 'DELETE', status: 204);
        $this->api($owner, "organizations/$org/members/$uid/member", 'DELETE', status: 204);
        foreach ([[$org,$other],[$second,$uid]] as [$id,$user]) {
            self::assertContains($role, self::valuesOf($this->api($owner, "organizations/$id/members/$user/roles", list: true)->items, 'id'));
        }
    }

    /** App roles withdraw only the named offer. */
    public function testTenantAppRolesWithdrawOnlyTheNamedOffer(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        $email = self::email();
        $uid = $t->addUser([], $email);
        $access = $t->signIn($uid)->accessToken;
        $first = self::record($this->invite($owner, $org, $email)->membership);
        $second = self::record($this->invite($owner, $org, $email, 'admin')->membership);
        $this->api($owner, "organizations/$org/members/$uid/member", 'DELETE', status: 204);
        self::assertSame('invalid', $this->accept($access, self::word($first->id))->status);
        self::assertSame('accepted', $this->accept($access, self::word($second->id))->status);
    }

    /** App roles end nothing while another role remains. */
    public function testTenantAppRolesEndNothingWhileAnotherRoleRemains(): void
    {
        $t = $this->tenant();
        [$owner,$org] = $this->owned();
        [$member,$uid,$email] = $this->join($owner, $org);
        $role = $t->addRole(['contract:read']);
        $this->grantRole($owner, $org, $uid, $role);
        $offer = $this->invite($owner, $org, $email, 'admin');
        $this->accept($member, self::word(self::record($offer->membership)->id));
        $this->api($owner, "organizations/$org/members/$uid/member", 'DELETE', status: 204);
        self::assertContains($role, self::valuesOf($this->api($owner, "organizations/$org/members/$uid/roles", list: true)->items, 'id'));
    }

    /** Account answers an empty uncached bucket. */
    public function testTenantAccountAnswersAnEmptyUncachedBucket(): void
    {
        $r = $this->api($this->person(), 'account', private: true);
        self::assertSame([], (array) self::record($r->userMetadata));
    }

    /** Account merges a patch shallowly. */
    public function testTenantAccountMergesAPatchShallowly(): void
    {
        $access = $this->person();
        $this->api($access, 'account', 'PATCH', ['userMetadata' => ['old' => 1,'keep' => true,'nested' => ['a' => 1]]]);
        $this->api($access, 'account', 'PATCH', ['userMetadata' => ['old' => null,'nested' => ['b' => 2]]]);
        $r = self::record($this->api($access, 'account')->userMetadata);
        self::assertFalse(property_exists($r, 'old'));
        self::assertTrue($r->keep);
        self::assertSame(['b' => 2], (array) $r->nested);
    }

    /** Account refuses anything but user metadata. */
    public function testTenantAccountRefusesAnythingButUserMetadata(): void
    {
        $access = $this->person();
        foreach ([[],['email' => self::email()],['userMetadata' => []],['userMetadata' => (object) [],'other' => true]] as $body) {
            $this->api($access, 'account', 'PATCH', $body, 400);
        }
    }

    /** Account bounds nesting to eight levels. */
    public function testTenantAccountBoundsNestingToEightLevels(): void
    {
        $access = $this->person();
        $data = ['a' => true];
        for ($i = 1;$i < 8;++$i) {
            $data = ['child' => $data];
        }
        $this->api($access, 'account', 'PATCH', ['userMetadata' => $data]);
        $this->api($access, 'account', 'PATCH', ['userMetadata' => ['child' => $data]], 400);
    }

    /** Account measures the limit in utf8 bytes. */
    public function testTenantAccountMeasuresTheLimitInUtf8Bytes(): void
    {
        $access = $this->person();
        $this->api($access, 'account', 'PATCH', ['userMetadata' => ['value' => str_repeat('é', 8200)]], 400);
        $this->api($access, 'account', 'PATCH', ['userMetadata' => ['value' => str_repeat('x', 8200)]]);
    }

    /** Account bounds the merged bucket. */
    public function testTenantAccountBoundsTheMergedBucket(): void
    {
        $access = $this->person();
        $chunk = str_repeat('x', 9000);
        $this->api($access, 'account', 'PATCH', ['userMetadata' => ['left' => $chunk]]);
        $this->api($access, 'account', 'PATCH', ['userMetadata' => ['right' => $chunk]], 400);
        self::assertSame(['left' => $chunk], (array) $this->api($access, 'account')->userMetadata);
    }

    /** Account refuses no bearer token. */
    public function testTenantAccountRefusesNoBearerToken(): void
    {
        $this->api(null, 'account', status: 401);
        $this->api(null, 'account', 'PATCH', [], 401);
    }

    /** Sessions list every sign in. */
    public function testTenantSessionsListEverySignIn(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $t->signIn($u);
        $access = $t->signIn($u)->accessToken;
        $rows = self::rows($this->api($access, 'account/sessions')->sessions);
        self::assertCount(2, $rows);
        self::assertTrue($rows[0]->current);
        self::assertFalse($rows[1]->current);
        self::assertNotSame($rows[0]->id, $rows[1]->id);
    }

    /** Sessions leave another browsers credential live. */
    public function testTenantSessionsLeaveAnotherBrowsersCredentialLive(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $one = $t->signIn($u);
        $two = $t->signIn($u);
        foreach ([$one,$two] as $login) {
            self::assertTrue($this->inspect($login->accessToken)->active);
        }
    }

    /** Sessions keep a refreshed credential on its session. */
    public function testTenantSessionsKeepARefreshedCredentialOnItsSession(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $login = $t->signIn($u);
        $t->signIn($u);
        $old = $this->sessionId($login->accessToken);
        self::assertSame($old, $this->sessionId($this->rotate($login)));
    }

    /** Sessions refuse ending the callers own. */
    public function testTenantSessionsRefuseEndingTheCallersOwn(): void
    {
        $access = $this->person();
        $id = $this->sessionId($access);
        self::assertSame('current_session', $this->api($access, "account/sessions/$id", 'DELETE', status: 409)->reason);
        self::assertTrue($this->inspect($access)->active);
    }

    /** Sessions end another and its tokens. */
    public function testTenantSessionsEndAnotherAndItsTokens(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $first = $t->signIn($u);
        $a = $first->accessToken;
        $id = $this->sessionId($a);
        $b = $t->signIn($u)->accessToken;
        $this->api($b, "account/sessions/$id", 'DELETE', status: 204);
        self::assertFalse($this->inspect($a)->active);
        self::assertTrue($this->inspect($b)->active);
        self::assertNotNull($first->refreshToken);
        $this->formCall('token', ['grant_type' => 'refresh_token','refresh_token' => $first->refreshToken->expose()], status: 400);
    }

    /** Sessions answer foreign and unknown ids alike. */
    public function testTenantSessionsAnswerForeignAndUnknownIdsAlike(): void
    {
        $a = $this->person();
        $b = $this->person();
        foreach ([$this->sessionId($a),self::unknownId(),'missing'] as $id) {
            $this->api($b, "account/sessions/$id", 'DELETE', status: 404);
        }
        self::assertTrue($this->inspect($a)->active);
    }

    /** Sessions end every other. */
    public function testTenantSessionsEndEveryOther(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $a = $t->signIn($u)->accessToken;
        $b = $t->signIn($u)->accessToken;
        $c = $t->signIn($u)->accessToken;
        self::assertSame(2, $this->api($c, 'account/sessions/revoke-others', 'POST')->revoked);
        foreach ([$a,$b] as $old) {
            self::assertFalse($this->inspect($old)->active);
        }
        self::assertCount(1, self::rows($this->api($c, 'account/sessions')->sessions));
    }

    /** Sessions end when a token from them is revoked. */
    public function testTenantSessionsEndWhenATokenFromThemIsRevoked(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $first = $t->signIn($u);
        $a = $first->accessToken;
        $b = $t->signIn($u)->accessToken;
        self::assertNotNull($first->refreshToken);
        $this->formCall('revocation', ['token' => $first->refreshToken->expose(),'token_type_hint' => 'refresh_token']);
        self::assertFalse($this->inspect($a)->active);
        self::assertCount(1, self::rows($this->api($b, 'account/sessions')->sessions));
    }

    /** Sessions revoke the earlier credential of the same browser. */
    public function testTenantSessionsRevokeTheEarlierCredentialOfTheSameBrowser(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $first = $t->signIn($u);
        $a = $first->accessToken;
        $id = $this->sessionId($a);
        $b = $t->signIn($u, sameBrowser: true)->accessToken;
        self::assertSame($id, $this->sessionId($b));
        self::assertFalse($this->inspect($a)->active);
        self::assertNotNull($first->refreshToken);
        $this->formCall('token', ['grant_type' => 'refresh_token','refresh_token' => $first->refreshToken->expose()], status: 400);
    }

    /** Sessions refuse a body that names anything. */
    public function testTenantSessionsRefuseABodyThatNamesAnything(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $a = $t->signIn($u)->accessToken;
        $id = $this->sessionId($a);
        $b = $t->signIn($u)->accessToken;
        $this->api($b, "account/sessions/$id", 'DELETE', ['id' => $id], 400);
        $this->api($b, 'account/sessions/revoke-others', 'POST', ['id' => $id], 400);
        self::assertTrue($this->inspect($a)->active);
    }

    /** Linked accounts are listed. */
    public function testTenantLinkedAccountsAreListed(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $email = self::email();
        $id = $t->linkAccount($u, 'github', $email);
        $r = $this->api($t->signIn($u)->accessToken, 'account/linked-accounts');
        $rows = self::rows($r->identities);
        self::assertCount(1, $rows);
        self::assertSame($id, $rows[0]->id);
        self::assertSame($email, $rows[0]->email);
        self::assertTrue($r->hasPassword);
    }

    /** Linked accounts disconnect while a password remains. */
    public function testTenantLinkedAccountsDisconnectWhileAPasswordRemains(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $id = $t->linkAccount($u, 'github', null);
        $access = $t->signIn($u)->accessToken;
        $this->api($access, "account/linked-accounts/$id", 'DELETE', status: 204);
        self::assertSame([], $this->api($access, 'account/linked-accounts')->identities);
    }

    /** Linked accounts keep the last way in. */
    public function testTenantLinkedAccountsKeepTheLastWayIn(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([], password: false);
        $id = $t->linkAccount($u, 'github', null);
        $access = $t->signIn($u)->accessToken;
        self::assertSame('last_method', $this->api($access, "account/linked-accounts/$id", 'DELETE', status: 409)->reason);
        $t->linkAccount($u, 'google', self::email());
        $this->api($access, "account/linked-accounts/$id", 'DELETE', status: 204);
    }

    /** Linked accounts answer foreign and unknown ids alike. */
    public function testTenantLinkedAccountsAnswerForeignAndUnknownIdsAlike(): void
    {
        $t = $this->tenant();
        $u = $t->addUser([]);
        $link = $t->linkAccount($u, 'github', null);
        $access = $this->person();
        foreach ([$link,self::unknownId(),'bad'] as $id) {
            $this->api($access, "account/linked-accounts/$id", 'DELETE', status: 404);
        }
    }

    /** Machine token names nobody. */
    public function testTenantMachineTokenNamesNobody(): void
    {
        $t = $this->tenant();
        $app = $t->addMachineClient(['identity:organizations:read'], ['resource_grants.read']);
        $r = $this->formCall('token', ['grant_type' => 'client_credentials','scope' => 'identity:organizations:read'], $app);
        self::assertSame('Bearer', $r->token_type);
        self::assertFalse(isset($r->refresh_token));
        $token = new Secret(self::word($r->access_token));
        $a = $this->inspect($token, $app);
        self::assertTrue($a->active);
        self::assertSame($app->id, $a->client_id);
        self::assertSame('identity:organizations:read', $a->scope);
        self::assertFalse(isset($a->sub) || isset($a->username) || isset($a->org_id));
        self::assertSame([], $a->permissions ?? []);
    }

    /** Machine token is inactive to another application. */
    public function testTenantMachineTokenIsInactiveToAnotherApplication(): void
    {
        self::assertSame(['active' => false], (array) $this->inspect($this->machine(), $this->tenant()->addMachineClient(['identity:organizations:read'])));
    }

    /** Machine token is refused to a public application. */
    public function testTenantMachineTokenIsRefusedToAPublicApplication(): void
    {
        $t = $this->tenant();
        $public = $t->addMachineClient(['identity:organizations:read'], confidential: false);
        self::assertNull($public->secret);
        $r = $this->formCall('token', ['grant_type' => 'client_credentials'], $public, 401);
        self::assertSame('invalid_client', $r->error);
        self::assertFalse(isset($r->access_token));
    }

    /** Machine token is refused beyond its registration. */
    public function testTenantMachineTokenIsRefusedBeyondItsRegistration(): void
    {
        $t = $this->tenant();
        self::assertSame('unauthorized_client', $this->formCall('token', ['grant_type' => 'client_credentials'], status: 400)->error);
        $app = $t->addMachineClient(['identity:organizations:read']);
        foreach (['openid','identity:organizations:read identity:organizations:write'] as $scope) {
            self::assertSame('invalid_scope', $this->formCall('token', ['grant_type' => 'client_credentials','scope' => $scope], $app, 400)->error);
        }
    }

    /** Organization id is accepted on refresh alone. */
    public function testTenantOrganizationIdIsAcceptedOnRefreshAlone(): void
    {
        $t = $this->tenant();
        $app = $t->addMachineClient(['identity:organizations:read']);
        $r = $this->formCall('token', ['grant_type' => 'client_credentials','organization_id' => $t->addOrganization()], $app, 400);
        self::assertSame('invalid_request', $r->error);
    }

    /** Machine token is refused where the tenant answers for a person. */
    public function testTenantMachineTokenIsRefusedWhereTheTenantAnswersForAPerson(): void
    {
        $m = $this->machine();
        foreach (['check','check/batch'] as $path) {
            self::assertSame('machine_token', $this->api($m, $path, 'POST', ['permissions' => 'contract:read'], 403)->reason);
        }
        foreach (['memberships','account','organizations'] as $path) {
            $this->api($m, $path, status: 403);
        }
        $tenant = $this->tenant();
        $http = $tenant->http();
        $doc = $http->json($http->request('GET', $tenant->issuer() . '/.well-known/openid-configuration'));
        $url = self::word($doc->userinfo_endpoint);
        self::assertStringStartsWith($tenant->issuer() . '/', $url);
        $response = $http->send($http->request('GET', $url)->withHeader('Authorization', 'Bearer ' . $m->expose()));
        self::assertSame(401, $response->getStatusCode());
    }

    /** Resource grants list holders. */
    public function testTenantResourceGrantsListHolders(): void
    {
        $t = $this->tenant();
        $uid = $t->addUser([]);
        $org = $t->addOrganization();
        $direct = self::unknownId();
        $t->grant(new CheckResource('contract_document', $direct), 'user', $uid, ['contract:read']);
        $shared = self::unknownId();
        $t->grant(new CheckResource('contract_document', $shared), 'organization', $org, ['contract:read']);
        $m = $this->machine();
        foreach ([[$direct,'user',$uid],[$shared,'organization',$org]] as [$id,$type,$subject]) {
            $r = $this->api($m, "resource-grants?type=contract_document&id=$id", private: true);
            $grants = self::rows($r->grants);
            self::assertCount(1, $grants);
            self::assertEqualsCanonicalizing(['builtInRole','id','roleId','roleName','roleSlug','subjectActive','subjectId','subjectName','subjectRole','subjectType'], array_keys((array) $grants[0]));
            self::assertSame($type, $grants[0]->subjectType);
            self::assertSame($subject, $grants[0]->subjectId);
            self::assertTrue($grants[0]->subjectActive);
        }
        self::assertSame([], $this->api($m, 'resource-grants?type=contract_document&id=unknown')->grants);
    }

    /** Resource grants are in role name order. */
    public function testTenantResourceGrantsAreInRoleNameOrder(): void
    {
        $t = $this->tenant();
        $res = new CheckResource('contract_document', self::unknownId());
        foreach (['write','read'] as $key) {
            $t->grant($res, 'user', $t->addUser([]), ['contract:' . $key]);
        }
        $names = self::valuesOf($this->api($this->machine(), 'resource-grants?type=contract_document&id=' . $res->id)->grants, 'roleName');
        self::assertCount(2, $names);
        $ordered = $names;
        natcasesort($ordered);
        self::assertSame(array_values($ordered), $names);
    }

    /** Resource grants are hidden without permission or scope. */
    public function testTenantResourceGrantsAreHiddenWithoutPermissionOrScope(): void
    {
        $t = $this->tenant();
        $direct = self::unknownId();
        $path = 'resource-grants?type=contract_document&id=' . $direct;
        $this->api(null, $path, status: 401);
        $t->grant(new CheckResource('contract_document', $direct), 'user', $t->addUser([]), ['contract:read']);
        foreach ([$this->machine(false),$this->machine(scope: null)] as $token) {
            $this->api($token, $path, status: 404);
        }
        self::assertSame('user_token', $this->api($this->person(), $path, status: 403)->reason);
    }

    /** Resource grants refuse bad resources. */
    public function testTenantResourceGrantsRefuseBadResources(): void
    {
        $m = $this->machine();
        foreach (['type=unknown&id=doc' => 'type','type=contract_document' => 'resource'] as $query => $field) {
            $r = $this->api($m, 'resource-grants?' . $query, status: 400);
            self::assertSame([$field], array_keys((array) $r->fieldErrors));
        }
    }

    /** Resource grants bound the type and id. */
    public function testTenantResourceGrantsBoundTheTypeAndId(): void
    {
        $t = $this->tenant();
        $t->grant(new CheckResource('contract_document', self::unknownId()), 'user', $t->addUser([]), ['contract:read']);
        $m = $this->machine();
        foreach ([65 => 'resource',64 => 'type'] as $length => $field) {
            $r = $this->api($m, 'resource-grants?type=' . str_repeat('t', $length) . '&id=x', status: 400);
            self::assertSame([$field], array_keys((array) $r->fieldErrors));
        }
        foreach ([str_repeat('x', 256),"bad\nid"] as $id) {
            $this->api($m, 'resource-grants?type=contract_document&id=' . rawurlencode($id), status: 400);
        }
        self::assertSame([], $this->api($m, 'resource-grants?type=contract_document&id=abc%C2%85def')->grants);
        self::assertSame([], $this->api($m, 'resource-grants?type=contract_document&id=' . str_repeat('x', 255))->grants);
    }
}

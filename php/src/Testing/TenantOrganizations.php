<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Psr\Http\Message\{ServerRequestInterface as Request, ResponseInterface as Response};
use Udibo\OAuth2\{BasicAuth,ClientRegistration,ErrorCode,OAuth2Error,Scope,Secret,Text,Token,TokenTypeHint,User};

/** @internal Part of the in-memory application fixture. */
trait TenantOrganizations
{
    use TenantOffers;

    /** @param list<array{id:string,...}> $rows */
    private function page(array $rows, #[\SensitiveParameter]Request $request): Response
    {
        $params = self::fields($request->getUri()->getQuery());
        $limit = is_numeric($params['limit'] ?? null) ? max(1, min(100, (int) $params['limit'])) : 20;
        $cursor = json_decode((string) base64_decode($params['cursor'] ?? '', true));
        usort($rows, static fn(array $a, array $b): int => strcmp($a['id'], $b['id']));
        $cursor = $cursor instanceof \stdClass ? $cursor : new \stdClass();
        $before = ($cursor->direction ?? null) === 'prev';
        $subset = $rows;
        if (is_string($cursor->id ?? null) && in_array($cursor->direction ?? null, ['next','prev'], true)) {
            $subset = array_filter($rows, static fn(array $row): bool => $before ? strcmp($row['id'], $cursor->id) < 0 : strcmp($row['id'], $cursor->id) > 0);
        }
        $data = array_slice($subset, $before ? -$limit : 0, $limit);
        $encode = static fn(string $id, string $direction): string => base64_encode(json_encode(compact('id', 'direction'), JSON_THROW_ON_ERROR));
        $next = $data === [] ? null : $encode($data[array_key_last($data)]['id'], 'next');
        $prev = $data !== [] && $data[0]['id'] !== $rows[0]['id'] ? $encode($data[0]['id'], 'prev') : null;
        return $this->json(['data' => $data,'cursors' => compact('next', 'prev'),'hasMore' => count($subset) > $limit]);
    }

    private function organizationApi(#[\SensitiveParameter]Request $request, string $user, \stdClass $input): Response
    {
        $parts = array_map('rawurldecode', explode('/', substr($request->getUri()->getPath(), strlen('/api/organizations/'))));
        $method = $request->getMethod();
        $id = $parts[0];
        $segment = $parts[1] ?? null;
        if ($id === 'offers') {
            if ($method === 'GET' && $segment === null) {
                return $this->offers($user);
            }
            if ($method === 'POST' && $segment !== null && ($parts[2] ?? null) === 'accept' && count($parts) === 3) {
                return $this->acceptOffer($user, $segment);
            }
        }
        if ($id === '' && $segment === null) {
            if ($method === 'GET') {
                return $this->page(array_values(array_filter($this->orgs, fn(array $row): bool => isset($this->members[$row['id']][$user]))), $request);
            }
            if ($method === 'POST') {
                return $this->writeOrg($input, $user, null);
            }
        }
        $roles = $this->members[$id][$user]['roles'] ?? [];
        if ($roles === [] || !isset($this->orgs[$id])) {
            return $this->problem(404, 'Organization not found');
        }
        if ($method === 'GET' && $segment === null) {
            return $this->json($this->orgs[$id]);
        }
        if ($method === 'GET' && $segment === 'members' && count($parts) === 2) {
            $rows = [];
            foreach ($this->tiers[$id] ?? [] as $tier) {
                if ($tier['acceptedAt'] === null) {
                    continue;
                }
                $holder = $this->users[$tier['userId']] ?? ['username' => 'Unknown user','email' => null];
                unset($tier['returnTo']);
                $rows[] = $tier + ['name' => $holder['name'] ?? $holder['username'],'email' => $holder['email']];
            }
            return $this->page($rows, $request);
        }
        if (array_intersect($roles, ['admin','owner']) === []) {
            return $this->problem(404, 'Organization not found');
        }
        $owner = in_array('owner', $roles, true);
        if ($method === 'PATCH' && $segment === null) {
            return $this->writeOrg($input, $user, $id);
        }
        if ($method === 'DELETE' && $segment === null) {
            if (!$owner) {
                return $this->problem(403, 'Only an owner of this organization can delete it.');
            }
            foreach ($this->grants as $g) {
                if ($g['holder'] === 'organization' && $g['subject'] === $id) {
                    return $this->problem(409, 'This organization still holds a role on ' . $g['type'] . ' ' . $g['id'] . '.');
                }
            }
            unset($this->orgs[$id],$this->members[$id],$this->assignments[$id],$this->tiers[$id]);
            return $this->json(null, 204);
        }
        if ($segment === 'member-roles' && $method === 'GET' && count($parts) === 2) {
            $keys = [];
            foreach (Text::form($request->getUri()->getQuery()) as [$key,$value]) {
                if ($key === 'permission') {
                    $keys[] = $value;
                }
            }
            if (count($keys) > 500) {
                return $this->invalid('permission', 'Name at most 500 permission keys, as many as a tenant may register');
            }
            if (in_array('', $keys, true)) {
                return $this->invalid('permission', 'Name a permission key in every permission parameter');
            }
            $rows = [['slug' => 'owner','name' => 'Owner'],['slug' => 'admin','name' => 'Admin'],['slug' => 'member','name' => 'Member']];
            foreach ($this->roles as $role) {
                if ($keys === [] || array_intersect($role['permissions'], array_diff($keys, array_keys($this->removed))) !== []) {
                    unset($role['permissions']);
                    $rows[] = $role;
                }
            }
            return $this->json($rows);
        }
        if ($segment === 'members' && isset($parts[2],$parts[3])) {
            if ($parts[3] === 'roles' && count($parts) <= 5) {
                return $this->appRole($id, $parts[2], $method, $parts[4] ?? null, $input);
            }
            if ($method === 'DELETE' && count($parts) === 4) {
                return $this->removeTier($id, $parts[2], $parts[3], $owner);
            }
        }
        if ($segment === 'invitations' && count($parts) <= 3) {
            return $this->invites($request, $id, $user, $owner, $parts[2] ?? null, $input);
        }
        return $this->problem(404, 'Not found');
    }

    private function writeOrg(\stdClass $input, string $user, ?string $id): Response
    {
        $existing = $id === null ? null : $this->orgs[$id];
        $name = property_exists($input, 'name') ? $input->name : ($existing['name'] ?? null);
        $slug = property_exists($input, 'slug') ? $input->slug : ($existing['slug'] ?? null);
        $metadata = property_exists($input, 'metadata') ? $input->metadata : ($existing['metadata'] ?? new \stdClass());
        if (!is_string($name) || $name === '' || mb_strlen($name) > 100 || preg_match('/\p{Cc}/u', $name) !== 0) {
            return $this->invalid('name', 'Invalid organization name');
        }
        if (!is_string($slug) || strlen($slug) > 100 || preg_match('/^[a-z0-9]+(?:-[a-z0-9]+)*$/D', $slug) !== 1) {
            return $this->invalid('slug', 'Must be lowercase letters, numbers and single hyphens');
        }
        if (!$metadata instanceof \stdClass || !self::validMetadata($metadata)) {
            return $this->invalid('metadata', 'Invalid metadata');
        }
        foreach ($this->orgs as $row) {
            if ($row['id'] !== $id && $row['slug'] === $slug) {
                return $this->problem(409, 'An organization with this slug already exists', ['constraint' => 'organizations_tenant_slug_unique']);
            }
        }
        if ($id === null) {
            $id = $this->id();
            $this->addOrganization($id, $slug, $name);
            $this->addMember($id, $user, ['owner']);
        }
        $this->orgs[$id] = ['id' => $id,'name' => $name,'slug' => $slug,'createdAt' => $existing['createdAt'] ?? $this->now(),'updatedAt' => $this->now(),'deletedAt' => null,'metadata' => $metadata];
        return $this->json($this->orgs[$id], $existing === null ? 201 : 200);
    }

    private function appRole(string $org, string $user, string $method, ?string $role, \stdClass $input): Response
    {
        if ($method === 'DELETE' && $role !== null) {
            if (in_array($role, ['owner','admin','support','member'], true)) {
                return $this->problem(403, 'Cannot revoke a built-in role');
            }
            $key = array_search($role, $this->assignments[$org][$user] ?? [], true);
            if ($key === false) {
                return $this->problem(404, 'role assignment not found');
            }
            unset($this->assignments[$org][$user][$key]);
            return $this->json(null, 204);
        }
        if ($role !== null) {
            return $this->problem(404, 'Not found');
        }
        if ($method === 'POST' && (!is_string($input->roleId ?? null) || $input->roleId === '')) {
            return $this->invalid('roleId', 'A role id is required');
        }
        if (!isset($this->members[$org][$user])) {
            return $this->problem(404, 'organization member not found');
        }
        if ($method === 'GET') {
            $rows = [];
            foreach ($this->assignments[$org][$user] ?? [] as $held) {
                $row = $this->roles[$held];
                $row['permissions'] = array_values(array_diff($row['permissions'], array_keys($this->removed)));
                $rows[] = $row + ['builtInRole' => null,'organizationId' => null];
            }
            usort($rows, static fn(array $a, array $b): int => strcasecmp($a['name'], $b['name']));
            return $this->json($rows);
        }
        $role = $input->roleId ?? null;
        if ($method !== 'POST' || !is_string($role) || !isset($this->roles[$role])) {
            return $this->problem(404, 'organization role not found');
        }
        $key = array_search($role, $this->assignments[$org][$user] ?? [], true);
        $created = $key === false;
        if ($key === false) {
            $key = $this->id();
            $this->assignments[$org][$user][$key] = $role;
        }
        return $this->json(['id' => $key,'subjectId' => $user,'subjectRole' => null,'roleId' => $role,'builtInRole' => null,'scopeType' => 'organization','scopeId' => $org,'created' => $created], 201);
    }
}

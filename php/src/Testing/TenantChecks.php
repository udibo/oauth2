<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Psr\Http\Message\{ServerRequestInterface as Request, ResponseInterface as Response};
use Udibo\OAuth2\{BasicAuth,ClientRegistration,ErrorCode,OAuth2Error,Scope,Secret,Text,Token,TokenTypeHint,User};

/** @internal Part of the in-memory application fixture. */
trait TenantChecks
{
    /** @return \stdClass&object{permissions:list<string>} */
    private function claims(string $user, ?string $org): \stdClass
    {
        $permissions = $this->users[$user]['permissions'];
        $data = [];
        if ($org !== null && isset($this->members[$org][$user])) {
            $membership = $this->members[$org][$user];
            $permissions = [...$permissions,...$membership['permissions']];
            foreach ($this->assignments[$org][$user] ?? [] as $role) {
                array_push($permissions, ...$this->roles[$role]['permissions']);
            }
            $data = ['org_id' => $org,'org_slug' => $this->orgs[$org]['slug'],'org_roles' => $membership['roles']];
        }
        return (object) (['permissions' => array_values(array_unique(array_diff($permissions, array_keys($this->removed))))] + $data);
    }

    /** @return list<string>|null */
    private static function names(mixed $input, int $limit): ?array
    {
        if (!is_array($input) || $input === [] || count($input) > $limit) {
            return null;
        }
        $names = [];
        foreach ($input as $name) {
            if (!is_string($name) || $name === '' || str_starts_with($name, "\0")) {
                return null;
            }
            $names[] = $name;
        }
        return $names;
    }

    /** @param list<string> $asked */
    private function answer(string $user, array $asked, ?string $type, ?string $id): \stdClass
    {
        $held = $this->claims($user, $type === 'organization' ? $id : null)->permissions;
        if ($type !== null && $type !== 'organization') {
            foreach ($this->grants as $grant) {
                if ($grant['type'] === $type && $grant['id'] === $id && ($grant['holder'] === 'user' ? $grant['subject'] === $user : isset($this->members[$grant['subject']][$user]))) {
                    $held = [...$held,...$grant['permissions']];
                }
            }
        }
        $results = new \stdClass();
        foreach ($asked as $key) {
            $results->{$key} = !isset($this->removed[$key]) && in_array($key, $held, true);
        }
        return $results;
    }

    private function check(string $user, ?string $org, \stdClass $input, bool $batch): Response
    {
        $list = $input->permissions ?? null;
        $asked = self::names(is_string($list) ? [$list] : $list, 50);
        if ($asked === null) {
            return $this->problem(400, 'permissions is invalid');
        }
        $type = $id = null;
        if (!$batch && !property_exists($input, 'resource')) {
            if ($org !== null) {
                $type = 'organization';
                $id = $org;
            }
        } else {
            $res = $input->resource ?? null;
            if (!$res instanceof \stdClass || !is_string($res->type ?? null)) {
                return $this->problem(400, 'resource is invalid');
            }
            $type = $res->type;
            if ($batch) {
                $ids = self::names($res->ids ?? null, 100);
                if ($ids === null || !isset($this->types[$type])) {
                    return $this->problem(400, 'resource is invalid');
                }
                $results = new \stdClass();
                foreach ($ids as $key) {
                    $results->{$key} = $this->answer($user, $asked, $type, $key);
                }
                return $this->json(['subject' => $user,'resource' => ['type' => $type],'results' => $results]);
            }
            if (!is_string($res->id ?? null)) {
                return $this->problem(400, 'resource is invalid');
            }
            $id = $res->id;
            if ($type === 'organization') {
                if (!isset($this->orgs[$id])) {
                    return $this->problem(404, 'Organization not found');
                }
            } elseif (!isset($this->types[$type])) {
                return $this->problem(400, 'resource.type "' . $type . '" is not registered');
            }
        }
        return $this->json(['subject' => $user,'resource' => $type === null ? null : ['type' => $type,'id' => $id],'results' => $this->answer($user, $asked, $type, $id)]);
    }

    /** @param Token<ClientRegistration,User> $token */
    private function listGrants(#[\SensitiveParameter]Request $request, #[\SensitiveParameter]Token $token): Response
    {
        if ($token->user !== null) {
            return $this->problem(403, 'Use the application credentials to read resource grants.', ['reason' => 'user_token']);
        }
        if (!in_array('identity:organizations:read', $token->scope->tokens ?? [], true) || !in_array('resource_grants.read', $this->apps[$token->client->id]['machine'], true)) {
            return $this->problem(404, 'Not found');
        }
        $params = self::fields($request->getUri()->getQuery());
        $type = $params['type'] ?? '';
        $id = $params['id'] ?? '';
        if ($type === '' || mb_strlen($type) > 64 || $id === '' || mb_strlen($id) > 255 || preg_match('/[\x00-\x1f\x7f]/', $id) === 1) {
            return $this->invalid('resource', 'Pass the resource as `type` and `id` query parameters.');
        }
        if (!isset($this->types[$type])) {
            return $this->invalid('type', 'No resource type "' . $type . '" is registered for this tenant.');
        }
        $rows = [];
        foreach ($this->grants as $g) {
            if ($g['type'] !== $type || $g['id'] !== $id) {
                continue;
            }
            $target = $g['subject'];
            $role = $g['role'];
            $builtIn = in_array($role, ['owner','admin','member'], true);
            $name = $g['holder'] === 'user' ? ($this->users[$target]['name'] ?? $this->users[$target]['username'] ?? null) : ($this->orgs[$target]['name'] ?? null);
            $rows[] = ['id' => $g['key'],'subjectType' => $g['holder'],'subjectId' => $target,'subjectRole' => null,'subjectName' => $name,'subjectActive' => $name !== null,'roleId' => $builtIn ? null : $g['roleId'],'builtInRole' => $builtIn ? $role : null,'roleSlug' => $role,'roleName' => $this->roleName($role)];
        }
        usort($rows, static fn(array $a, array $b): int => strcasecmp($a['roleName'], $b['roleName']));
        return $this->json(['resource' => ['type' => $type,'id' => $id],'grants' => $rows]);
    }

    private function invalid(string $field, string $message): Response
    {
        return $this->problem(400, $message, ['fieldErrors' => [$field => $message]]);
    }
}

<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Psr\Http\Message\{ServerRequestInterface as Request, ResponseInterface as Response};
use Udibo\OAuth2\{BasicAuth,ClientRegistration,ErrorCode,OAuth2Error,Scope,Secret,Text,Token,TokenTypeHint,User};

/** @internal Part of the in-memory application fixture. */
trait TenantOffers
{
    /** @var array<string,array<string,array{id:string,organizationId:string,userId:string,role:string,invitedByUserId:?string,acceptedAt:?string,returnTo:?string,createdAt:string,updatedAt:string,deletedAt:null}>> */
    private array $tiers = [];
    /** @var array<string,array{id:string,organizationId:string,email:string,role:string,invitedByUserId:string,acceptedAt:?string,acceptedByUserId:?string,returnTo:?string,createdAt:string,updatedAt:string,expiresAt:string,deletedAt:?string}> */
    private array $invitations = [];
    /** @var array<string,true> */
    private array $origins = [];

    private static function webOrigin(string $url): ?string
    {
        $parts = parse_url($url);
        if (!isset($parts['scheme'],$parts['host']) || isset($parts['user']) || !in_array($parts['scheme'], ['http','https'], true) || str_contains($url, '\\') || preg_match('/[\x00-\x20\x7f]/', $url) !== 0) {
            return null;
        }
        return $parts['scheme'] . '://' . strtolower($parts['host']) . ':' . ($parts['port'] ?? ($parts['scheme'] === 'http' ? 80 : 443));
    }

    private function newTier(string $org, string $user, string $role, ?string $inviter, bool $accepted, ?string $returnTo = null): string
    {
        $id = $this->id();
        $now = $this->now();
        $this->tiers[$org][$id] = ['id' => $id,'organizationId' => $org,'userId' => $user,'role' => $role,'invitedByUserId' => $inviter,'acceptedAt' => $accepted ? $now : null,'returnTo' => $returnTo,'createdAt' => $now,'updatedAt' => $now,'deletedAt' => null];
        return $id;
    }

    private function dropTiers(string $org, string $user): void
    {
        foreach ($this->tiers[$org] ?? [] as $key => $tier) {
            if ($tier['userId'] === $user) {
                unset($this->tiers[$org][$key]);
            }
        }
    }

    private function removeTier(string $org, string $user, string $role, bool $owner): Response
    {
        if ($role === 'owner' && !$owner) {
            return $this->problem(403, 'Only an owner may revoke the owner role.');
        }
        foreach ($this->tiers[$org] ?? [] as $key => $tier) {
            if ($tier['userId'] !== $user || $tier['role'] !== $role) {
                continue;
            }
            if ($tier['acceptedAt'] !== null && $role === 'owner' && count(array_filter($this->members[$org], static fn(array $row): bool => in_array('owner', $row['roles'], true))) <= 1) {
                return $this->problem(409, 'This is the last owner.');
            }
            unset($this->tiers[$org][$key]);
            if ($tier['acceptedAt'] !== null) {
                $left = array_values(array_diff($this->members[$org][$user]['roles'], [$role]));
                if ($left !== []) {
                    $this->members[$org][$user]['roles'] = $left;
                } else {
                    $this->removeMember($org, $user);
                    $email = strtolower($this->users[$user]['email'] ?? '');
                    foreach ($this->invitations as $id => $inv) {
                        if ($inv['organizationId'] === $org && $inv['email'] === $email && $inv['acceptedAt'] === null && $inv['deletedAt'] === null) {
                            $this->invitations[$id]['deletedAt'] = $this->now();
                        }
                    }
                }
            }
            return $this->json(null, 204);
        }
        return $this->problem(404, 'Organization membership not found');
    }

    private static function userKey(int|string $key): string
    {
        return (string) $key;
    }

    private function invites(#[\SensitiveParameter]Request $request, string $org, string $manager, bool $owner, ?string $key, \stdClass $input): Response
    {
        $method = $request->getMethod();
        if ($method === 'GET' && $key === null) {
            $filter = self::fields($request->getUri()->getQuery())['status'] ?? '';
            if (!in_array($filter, ['','outstanding','unaccepted'], true)) {
                return $this->invalid('status', 'status must be outstanding or unaccepted');
            }
            $rows = [];
            foreach ($this->invitations as $inv) {
                if ($inv['organizationId'] === $org && $inv['deletedAt'] === null && ($filter === '' || $inv['acceptedAt'] === null) && ($filter !== 'outstanding' || $inv['expiresAt'] > $this->now())) {
                    $rows[] = $inv;
                }
            }
            return $this->page($rows, $request);
        }
        if ($method === 'DELETE' && $key !== null) {
            $inv = $this->invitations[$key] ?? null;
            if ($inv === null || $inv['organizationId'] !== $org || $inv['deletedAt'] !== null || $inv['acceptedAt'] !== null) {
                return $this->problem(404, 'Organization invitation not found');
            }
            $this->invitations[$key]['deletedAt'] = $this->now();
            $this->invitations[$key]['updatedAt'] = $this->now();
            return $this->json(null, 204);
        }
        if ($method !== 'POST' || $key !== null) {
            return $this->problem(404, 'Not found');
        }
        if (!is_string($input->email ?? null) || preg_match('/^[^\s@]+@[^\s@]+\.[^\s@]+$/D', $input->email) !== 1) {
            return $this->invalid('email', 'Enter a valid email address');
        }
        $email = strtolower($input->email);
        $role = $input->role ?? null;
        if (!is_string($role) || !in_array($role, ['admin','member','owner',...array_column($this->roles, 'slug')], true)) {
            return $this->invalid('role', 'The role is not defined');
        }
        if ($role === 'owner' && !$owner) {
            return $this->problem(403, 'Only an owner can offer the owner role.');
        }
        $returnTo = $input->return_to ?? null;
        if (($returnTo !== null || property_exists($input, 'return_to')) && (!is_string($returnTo) || strlen($returnTo) > 2048 || preg_match('/\p{Cc}/u', $returnTo) !== 0
            || !(str_starts_with($returnTo, '/') && !str_starts_with($returnTo, '//') && !str_contains($returnTo, '\\') || isset($this->origins[self::webOrigin($returnTo) ?? ''])))) {
            return $this->invalid('return_to', 'Unregistered return address');
        }
        foreach ($this->invitations as $inv) {
            if ($inv['email'] === $email && $inv['organizationId'] === $org && $inv['role'] === $role && $inv['acceptedAt'] === null && $inv['deletedAt'] === null) {
                return $this->problem(409, 'Invitation already exists');
            }
        }
        foreach ($this->users as $key => $profile) {
            $uid = self::userKey($key);
            if (strtolower($profile['email'] ?? '') !== $email) {
                continue;
            }
            foreach ($this->tiers[$org] ?? [] as $tier) {
                if ($tier['userId'] === $uid && $tier['role'] === $role) {
                    return $this->problem(409, 'That person already holds the role.', ['constraint' => 'organization_memberships_unique']);
                }
            }
            $id = $this->newTier($org, $uid, $role, $manager, false, $returnTo);
            return $this->json(['status' => 'membership','membership' => $this->tiers[$org][$id]], 201);
        }
        $now = $this->now();
        $id = $this->id();
        $expires = $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->modify('+7 days')->format('Y-m-d\TH:i:s.v\Z');
        $this->invitations[$id] = ['id' => $id,'email' => $email,'role' => $role,'organizationId' => $org,'invitedByUserId' => $manager,'expiresAt' => $expires,'acceptedAt' => null,'acceptedByUserId' => null,'returnTo' => $returnTo,'createdAt' => $now,'updatedAt' => $now,'deletedAt' => null];
        return $this->json(['status' => 'invitation','invitation' => $this->invitations[$id]], 201);
    }

    private function offers(string $user): Response
    {
        $profile = $this->users[$user];
        $email = $profile['email'];
        $offers = [];
        foreach ($this->tiers as $tiers) {
            foreach ($tiers as $row) {
                if ($row['userId'] === $user && $row['acceptedAt'] === null) {
                    $offers[] = $row;
                }
            }
        }
        if ($email !== null && $profile['emailVerified']) {
            foreach ($this->invitations as $row) {
                if ($row['email'] === strtolower($email) && $row['acceptedAt'] === null && $row['deletedAt'] === null && $row['expiresAt'] > $this->now() && isset($this->orgs[$row['organizationId']])) {
                    $offers[] = $row;
                }
            }
        }
        $rows = [];
        foreach ($offers as $row) {
            $rows[] = ['id' => $row['id'],'organizationName' => $this->orgs[$row['organizationId']]['name'],'roleName' => $this->roleName($row['role'])];
        }
        return $this->json(['offers' => $rows,'unverifiedEmail' => $profile['emailVerified'] ? null : $email]);
    }

    private function roleName(string $role): string
    {
        foreach ($this->roles as $row) {
            if ($row['slug'] === $role) {
                return $row['name'];
            }
        }
        return in_array($role, ['member','admin','owner'], true) ? ucfirst($role) : $role;
    }

    private function acceptOffer(string $user, string $key): Response
    {
        $inv = $this->invitations[$key] ?? null;
        if ($inv !== null && $inv['deletedAt'] === null && $inv['acceptedAt'] === null) {
            $profile = $this->users[$user];
            if (!$profile['emailVerified'] || strtolower($profile['email'] ?? '') !== $inv['email']) {
                return $this->json(['status' => 'wrong-account']);
            }
            if ($inv['expiresAt'] <= $this->now()) {
                return $this->json(['status' => 'expired']);
            }
            $org = $inv['organizationId'];
            if (!isset($this->orgs[$org])) {
                return $this->json(['status' => 'invalid']);
            }
            $this->invitations[$key]['acceptedAt'] = $this->now();
            $this->invitations[$key]['acceptedByUserId'] = $user;
            $this->invitations[$key]['updatedAt'] = $this->now();
            $key = $this->newTier($org, $user, $inv['role'], $inv['invitedByUserId'], false);
        }
        foreach ($this->tiers as $org => $rows) {
            $row = $rows[$key] ?? null;
            if ($row === null || $row['userId'] !== $user || $row['acceptedAt'] !== null) {
                continue;
            }
            $row['acceptedAt'] = $this->now();
            $row['updatedAt'] = $this->now();
            $row['returnTo'] = null;
            $this->tiers[$org][$key] = $row;
            $this->members[$org][$user] ??= ['roles' => [],'permissions' => []];
            $this->members[$org][$user]['roles'][] = $row['role'];
            return $this->json(['status' => 'accepted','membership' => $row]);
        }
        return $this->json(['status' => 'invalid']);
    }
}

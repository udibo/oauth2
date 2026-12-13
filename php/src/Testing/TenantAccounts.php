<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Testing;

use Psr\Http\Message\{ServerRequestInterface as Request, ResponseInterface as Response};
use Udibo\OAuth2\{BasicAuth,ClientRegistration,ErrorCode,OAuth2Error,Scope,Secret,Text,Token,TokenTypeHint,User};

/** @internal Part of the in-memory application fixture. */
trait TenantAccounts
{
    /** @var array<string,array<string,array{id:string,provider:string,displayName:string,email:?string,createdAt:string}>> */
    private array $accounts = [];

    /** Seed a connected identity for a user and return its identifier. */
    public function linkAccount(string $userId, string $provider, ?string $email = null, ?string $displayName = null): string
    {
        if (!isset($this->users[$userId])) {
            throw new \InvalidArgumentException('Unknown user');
        }
        $id = $this->id();
        $this->accounts[$userId][$id] = ['id' => $id,'provider' => $provider,'displayName' => $displayName ?? $provider,'email' => $email,'createdAt' => $this->now()];
        return $id;
    }

    private static function validMetadata(mixed $value): bool
    {
        if (!$value instanceof \stdClass) {
            return false;
        }
        try {
            $json = json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES, 8);
            return strlen($json) <= 16384 && !str_contains($json, '\u0000');
        } catch (\JsonException) {
            return false;
        }
    }

    private function accountApi(#[\SensitiveParameter]Request $request, string $user, string $key, \stdClass $input): Response
    {
        $method = $request->getMethod();
        $path = $request->getUri()->getPath();
        $profile = $this->users[$user];
        if ($path === '/api/account' && ($method === 'GET' || $method === 'PATCH')) {
            $metadata = clone $profile['metadata'];
            if ($method === 'PATCH') {
                if (array_keys((array) $input) !== ['userMetadata']) {
                    return $this->problem(400, 'Only userMetadata may be written here');
                }
                if (!$input->userMetadata instanceof \stdClass || !self::validMetadata($input->userMetadata)) {
                    return $this->invalid('userMetadata', 'Invalid metadata');
                }
                foreach ((array) $input->userMetadata as $name => $value) {
                    if ($value === null) {
                        unset($metadata->{$name});
                    } else {
                        $metadata->{$name} = $value;
                    }
                }
                if (!self::validMetadata($metadata)) {
                    return $this->invalid('userMetadata', 'Invalid metadata');
                }
                $this->users[$user]['metadata'] = $metadata;
            }
            return $this->json(['userMetadata' => $metadata]);
        }
        $current = $this->signed[$key]['session'] ?? null;
        if ($method === 'GET' && $path === '/api/account/sessions') {
            $list = [];
            foreach ($this->sessions as $id => $row) {
                if ($row['user'] !== $user) {
                    continue;
                }
                unset($row['secret'],$row['user']);
                $list[] = ['id' => $id,'current' => $id === $current] + $row;
            }
            usort($list, static fn(array $a, array $b): int => $a['current'] !== $b['current'] ? ($b['current'] <=> $a['current']) : strcmp($b['lastActiveAt'], $a['lastActiveAt']));
            return $this->json(['sessions' => $list]);
        }
        if ($method === 'GET' && $path === '/api/account/linked-accounts') {
            return $this->json(['identities' => array_values($this->accounts[$user] ?? []),'hasPassword' => $profile['hasPassword'],'connectable' => []]);
        }
        $raw = trim((string) $request->getBody());
        if ($raw !== '' && (!json_decode($raw) instanceof \stdClass || (array) $input !== [])) {
            return $this->problem(400, 'The request body must be empty');
        }
        if ($method === 'POST' && $path === '/api/account/sessions/revoke-others') {
            if ($current === null || !isset($this->sessions[$current])) {
                return $this->problem(409, 'Session not found.', ['reason' => 'current_session_required']);
            }
            $count = 0;
            foreach ($this->sessions as $id => $row) {
                if ($id !== $current && $row['user'] === $user) {
                    $this->endSession($id);
                    ++$count;
                }
            }
            return $this->json(['revoked' => $count]);
        }
        if ($method === 'DELETE' && preg_match('~^/api/account/(sessions|linked-accounts)/([^/]+)$~D', $path, $m) === 1) {
            $id = rawurldecode($m[2]);
            if ($m[1] === 'sessions') {
                if ($id === $current) {
                    return $this->problem(409, 'Use sign out for the current session.', ['reason' => 'current_session']);
                }
                if (($this->sessions[$id]['user'] ?? null) !== $user) {
                    return $this->problem(404, 'Session not found.');
                }
                $this->endSession($id);
            } else {
                if (!isset($this->accounts[$user][$id])) {
                    return $this->problem(404, 'Connected account not found.');
                }
                if (!$profile['hasPassword'] && count($this->accounts[$user]) === 1) {
                    return $this->problem(409, 'This is your only way to sign in.', ['reason' => 'last_method']);
                }
                unset($this->accounts[$user][$id]);
            }
            return $this->json(null, 204);
        }
        return $this->problem(404, 'Not found');
    }
}

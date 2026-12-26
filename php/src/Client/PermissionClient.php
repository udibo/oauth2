<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Udibo\OAuth2\{ErrorCode, OAuth2Error, PermissionAnswer, Secret};

/**
 * Ask the hosted Udibo service which permissions an access token grants.
 * @example examples/app-with-external-auth/index.php
 */
final readonly class PermissionClient
{
    /** Use the trusted check endpoint and a PSR-18 transport with redirects disabled. */
    public function __construct(private ClientHttp $http, private string $endpoint)
    {
        ClientHttp::endpoint($endpoint);
    }

    /**
     * Check one permission or a list in a single request. A refused or incomplete
     * response throws an upstream OAuth2Error. For organization permissions,
     * pass new CheckResource('organization', $id) even when the account
     * belongs to one organization. A resource returned without a matching
     * request is refused.
     *
     * @example examples/permissions.php
     * @param string|list<string> $permissions
     */
    public function checkPermissions(
        #[\SensitiveParameter]
        Secret $accessToken,
        string|array $permissions,
        ?CheckResource $resource = null,
    ): CheckPermissionsResult {
        if (preg_match('~^[a-zA-Z0-9._+\-/\x7e]+=*$~D', $accessToken->expose()) !== 1) {
            throw new \InvalidArgumentException('Expected a Bearer credential');
        }
        $names = self::snapshot(is_string($permissions) ? [$permissions] : $permissions);
        $payload = ['permissions' => is_string($permissions) ? $permissions : $names];
        if ($resource !== null) {
            $payload['resource'] = $resource;
        }
        $json = json_encode($payload, JSON_THROW_ON_ERROR);
        try {
            $request = $this->http->request('POST', $this->endpoint, $json)
                ->withHeader('Content-Type', 'application/json')
                ->withHeader('Authorization', 'Bearer ' . $accessToken->expose());
            $response = $this->http->send($request, ClientHttp::MAX_RESPONSE_BYTES, successOnly: true);
        } catch (\UnexpectedValueException) {
            throw OAuth2Error::upstream(ErrorCode::ServerError);
        } catch (\Throwable) {
            throw OAuth2Error::upstream(ErrorCode::TemporarilyUnavailable);
        }
        $status = $response->getStatusCode();
        if ($status < 200 || $status >= 300) {
            if ($status < 400) {
                throw OAuth2Error::upstream(ErrorCode::ServerError);
            }
            $values = $response->getHeader('Retry-After');
            $seconds = count($values) === 1 && preg_match('/^[0-9]{1,9}$/D', $values[0]) === 1 ? (int) $values[0] : null;
            $data = json_decode((string) $response->getBody(), depth: 64);
            $code = is_object($data) && is_string($data->error ?? null) && preg_match('/^[A-Za-z0-9_.-]{1,128}$/D', $data->error) === 1
                ? $data->error : null;
            throw OAuth2Error::upstream(
                $status >= 500 ? ErrorCode::TemporarilyUnavailable : ErrorCode::ServerError,
                upstreamStatus: $status,
                upstreamCode: $code,
                retryAfterSeconds: $seconds,
            );
        }
        $body = (string) $response->getBody();
        $answer = json_decode(str_starts_with($body, "\xef\xbb\xbf") ? substr($body, 3) : $body, depth: 64);
        $checked = PermissionAnswer::validate($answer, $names, $resource === null ? null : (object) (array) $resource);
        return new CheckPermissionsResult($checked->subject, $resource, $checked->results);
    }

    /**
     * @param array<array-key,mixed> $names
     * @return list<string>
     */
    private static function snapshot(array $names): array
    {
        if (!array_is_list($names)) {
            throw new \InvalidArgumentException('Expected a list of permissions');
        }
        $copy = [];
        foreach ($names as $name) {
            if (!is_string($name) || str_starts_with($name, "\0")) {
                throw new \InvalidArgumentException('Expected permission names');
            }
            $copy[] = $name;
        }
        return $copy;
    }
}

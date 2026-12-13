<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Client\ClientHttp;

/** GitHub sign-in with PKCE and separate retrieval of email verification status. */
final readonly class GithubProvider implements ExternalProviderInterface
{
    private ExternalHttp $transport;
    /** @var list<string> */
    private array $scopes;
    /** @param list<string> $scopes Permissions requested from GitHub. */
    public function __construct(private string $clientId, #[\SensitiveParameter] private Secret $clientSecret, ClientHttp $http, array $scopes = ['read:user','user:email'])
    {
        if ($clientId === '' || $clientSecret->expose() === '') {
            throw new ExternalAuthError('github', ExternalAuthErrorCode::Configuration);
        }
        $this->transport = new ExternalHttp('github', $http);
        $this->scopes = array_map(static fn(string $s): string => $s, $scopes);
    }
    /** Identifier used for account binding. */
    public function id(): string
    {
        return 'github';
    }
    /** Label for the sign-in page. */
    public function displayName(): string
    {
        return 'GitHub';
    }
    /** @return list<string> Default GitHub permissions. */
    public function defaultScopes(): array
    {
        return $this->scopes;
    }
    /** Always bind the code to the initiating request. */
    public function usesPkce(): bool
    {
        return true;
    }
    /** GitHub uses a profile endpoint without ID tokens. */
    public function usesNonce(): bool
    {
        return false;
    }
    /** Generate the GitHub authorization redirect. */
    public function buildAuthorizationUrl(#[\SensitiveParameter] ExternalAuthorizationUrlInput $request): Secret
    {
        return ExternalHttp::redirect('https://github.com/login/oauth/authorize', $this->clientId, $request, github: true);
    }
    private static function subject(mixed $id): string
    {
        if ((is_int($id) || is_float($id)) && $id > 0 && $id <= 9007199254740991 && (float) (int) $id === (float) $id) {
            return (string) (int) $id;
        }
        if (is_string($id) && preg_match('/^[1-9][0-9]{0,19}$/D', $id) === 1 && (strlen($id) < 20 || strcmp($id, '18446744073709551615') <= 0)) {
            return $id;
        }
        throw new ExternalAuthError('github', ExternalAuthErrorCode::ProviderError, true);
    }
    /** Prefer the primary email, then a verified email, then the first available address. */
    public function fetchProfile(#[\SensitiveParameter] ExternalProfileInput $callback): ExternalProfile
    {
        if ($callback->iss !== null && $callback->iss !== 'https://github.com') {
            throw new ExternalAuthError('github', ExternalAuthErrorCode::InvalidCallback);
        }
        $tokens = $this->transport->exchange('https://github.com/login/oauth/access_token', $callback, $this->clientId, $this->clientSecret, github: true);
        $token = new Secret(is_string($tokens->access_token) ? $tokens->access_token : throw new \LogicException('Missing checked access token'));
        $user = $this->transport->json('https://api.github.com/user', bearer: $token, accept: 'application/vnd.github+json');
        if (!$user instanceof \stdClass) {
            throw new ExternalAuthError('github', ExternalAuthErrorCode::ProviderError, true);
        }
        $id = self::subject($user->id ?? null);
        $emails = $this->transport->json('https://api.github.com/user/emails', bearer: $token, accept: 'application/vnd.github+json', optional: true);
        $email = is_string($user->email ?? null) ? $user->email : null;
        $verified = false;
        if (is_array($emails)) {
            $user->emails = $emails;
            $chosen = false;
            foreach ($emails as $entry) {
                if (!$entry instanceof \stdClass || !is_string($entry->email ?? null) || $entry->email === '') {
                    continue;
                }
                $primary = ($entry->primary ?? null) === true;
                $checked = ($entry->verified ?? null) === true;
                if (!$chosen || $primary || (!$verified && $checked)) {
                    $chosen = true;
                    $email = $entry->email;
                    $verified = $checked;
                }
                if ($primary) {
                    break;
                }
            }
        }
        return new ExternalProfile('github', $id, $verified, $email, is_string($user->name ?? null) ? $user->name : null, picture: is_string($user->avatar_url ?? null) ? $user->avatar_url : null, raw: $user);
    }
}

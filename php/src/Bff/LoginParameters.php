<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Client\DirectClient;
use Udibo\OAuth2\{ErrorCode,OAuth2Error,Scope};

/** @internal Frozen authorization policy. Browser values are resolved separately per request. */
final readonly class LoginParameters
{
    /** @var array<string,string> */
    private array $fixed;
    /** @var list<string> */
    private array $forward;
    public ?int $maxAge;
    public bool $scopeForwarded;

    /**
     * @param array<array-key,mixed> $fixed
     * @param array<array-key,mixed> $forwarded
     */
    public function __construct(private ?Scope $scope, ?int $maxAge, array $fixed, array $forwarded)
    {
        $ageProvided = $maxAge !== null;
        $params = [];
        $pinned = [];
        if ($maxAge !== null) {
            $params['max_age'] = (string) $maxAge;
            $pinned['max_age'] = true;
        }
        foreach ($fixed as $key => $value) {
            $name = self::name($key);
            $folded = strtolower($name);
            if (!is_string($value) || ($folded === 'scope' && $scope !== null) || ($folded === 'max_age' && $ageProvided)) {
                throw new \InvalidArgumentException('Invalid or conflicting pinned authorization parameter');
            }
            if ($folded === 'scope') {
                new Scope($value);
            }
            if ($folded === 'max_age' && $value !== '') {
                if (preg_match('/^[0-9]+$/D', $value) !== 1 || (int) $value > 9007199254740991) {
                    throw new \InvalidArgumentException('Invalid pinned max_age');
                }
                $maxAge = min($maxAge ?? PHP_INT_MAX, (int) $value);
            }
            $pinned[$folded] = true;
            $params[$name] = $value;
        }
        $names = [];
        $scopeForwarded = false;
        foreach ($forwarded as $key) {
            $name = self::name($key);
            $folded = strtolower($name);
            if (isset($pinned[$folded]) || in_array($folded, ['max_age','acr_values'], true)) {
                throw new \InvalidArgumentException('Cannot forward an authentication control or pinned parameter');
            }
            $scopeForwarded = $scopeForwarded || $folded === 'scope';
            $names[] = $name;
        }
        $this->fixed = $params;
        $this->forward = $names;
        $this->maxAge = $maxAge;
        $this->scopeForwarded = $scopeForwarded;
    }

    private static function name(mixed $name): string
    {
        if (!is_string($name) || strtolower($name) === 'response_mode') {
            throw new \InvalidArgumentException('Invalid authorization parameter name');
        }
        if (strtolower($name) !== 'scope') {
            DirectClient::validateExtras([$name => '']);
        }
        return $name;
    }

    /**
     * @param array<array-key,string> $query
     * @return array{?Scope,array<string,string>}
     */
    public function resolve(#[\SensitiveParameter] array $query): array
    {
        $params = $this->fixed;
        foreach ($this->forward as $name) {
            if (isset($query[$name])) {
                $params[$name] = $query[$name];
            }
        }
        $scope = $this->scope;
        $extra = [];
        foreach ($params as $name => $value) {
            if (strtolower($name) === 'scope') {
                try {
                    $scope = $value === '' ? $this->scope : new Scope($value);
                } catch (\InvalidArgumentException) {
                    throw new OAuth2Error(ErrorCode::InvalidScope);
                }
            } else {
                $extra[strtolower($name) === 'prompt' ? 'prompt' : $name] = $value;
            }
        }
        if (($extra['prompt'] ?? null) === '') {
            unset($extra['prompt']);
        }
        return [$scope,$extra];
    }
}

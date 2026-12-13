<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Text;

/**
 * Route a trimmed login identifier to the corresponding application lookup.
 * @template TUser
 */
final readonly class IdentifierResolver
{
    /**
     * @param null|(\Closure(string):?TUser) $email
     * @param null|(\Closure(string):?TUser) $username
     * @param null|(\Closure(string):?TUser) $phone
     */
    public function __construct(
        private ?\Closure $email = null,
        private ?\Closure $username = null,
        private ?\Closure $phone = null,
    ) {}

    /**
     * Use only the matching lookup. Missing lookups return null.
     * @return TUser|null
     */
    public function __invoke(string $identifier): mixed
    {
        ['kind' => $kind, 'value' => $value] = Text::identifier($identifier);
        $lookup = match ($kind) {
            'email' => $this->email,
            'phone' => $this->phone,
            'username' => $this->username,
        };
        return $lookup === null ? null : $lookup($value);
    }
}

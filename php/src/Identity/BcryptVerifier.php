<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;
use Udibo\OAuth2\Crypto\Password;

/** Import an explicitly selected bcrypt credential using PHP's password provider. */
final readonly class BcryptVerifier implements LegacyPasswordVerifierInterface
{
    /** Set a ceiling for the logarithmic work factor and a stable audit label. */
    public function __construct(private int $maxCost = 14, private string $id = 'bcrypt')
    {
        if ($maxCost < 4 || $maxCost > 14 || $id === '') {
            throw new \InvalidArgumentException('Expected a cost from 4 to 14 and an audit label');
        }
    }
    /** Source label used in the password migration event. */
    public function id(): string
    {
        return $this->id;
    }
    /** Recognize bounded 2a, 2b and 2y credentials. */
    public function canVerify(#[\SensitiveParameter] Secret $stored): bool
    {
        return preg_match('~^\$2[aby]\$([0-9]{2})\$[./a-zA-Z0-9]{53}$~D', $stored->expose(), $parts) === 1 && (int) $parts[1] >= 4 && (int) $parts[1] <= $this->maxCost;
    }
    /** Preserve bcrypt's 72-byte input limit during migration. */
    public function verify(#[\SensitiveParameter] Secret $password, #[\SensitiveParameter] Secret $stored): bool
    {
        return $this->canVerify($stored) && Password::verify($password, $stored);
    }
}

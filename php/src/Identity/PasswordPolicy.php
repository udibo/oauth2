<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** UTF-16 password length bounds plus application checks. */
final readonly class PasswordPolicy
{
    /**
     * A validator returns a message on rejection and null on success.
     * @param list<\Closure(Secret):?string> $validators
     */
    public function __construct(
        /** Minimum length in UTF-16 code units. */
        public int $minLength = 8,
        /** Maximum length in UTF-16 code units. */
        public int $maxLength = 256,
        private array $validators = [],
    ) {
        if ($minLength < 0 || $maxLength < 0) {
            throw new \InvalidArgumentException('Negative password length');
        }
    }
    /** Collect failures, propagating validator exceptions to the caller. */
    public function check(#[\SensitiveParameter] Secret $password): PasswordPolicyResult
    {
        $bytes = $password->expose();
        if (!mb_check_encoding($bytes, 'UTF-8')) {
            return new PasswordPolicyResult(['Invalid password encoding.']);
        }
        $units = intdiv(strlen(mb_convert_encoding($bytes, 'UTF-16LE', 'UTF-8')), 2);
        $issues = [];
        if ($units < $this->minLength) {
            $issues[] = "Password must be at least {$this->minLength} characters.";
        }
        if ($units > $this->maxLength) {
            $issues[] = "Password must be at most {$this->maxLength} characters.";
        }
        foreach ($this->validators as $validator) {
            $issue = $validator($password);
            if ($issue !== null && $issue !== '') {
                $issues[] = $issue;
            }
        }
        return new PasswordPolicyResult($issues);
    }
    /** Reject a weak password or validator outage without exposing diagnostics. */
    public function assertValid(#[\SensitiveParameter] Secret $password): void
    {
        try {
            $result = $this->check($password);
        } catch (IdentityError $error) {
            throw $error;
        } catch (\Throwable $error) {
            throw new IdentityError(IdentityErrorCode::WeakPassword, previous: $error);
        }
        if (!$result->ok || $password->expose() === '') {
            throw new IdentityError(IdentityErrorCode::WeakPassword);
        }
    }
}

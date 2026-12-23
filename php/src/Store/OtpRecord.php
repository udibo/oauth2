<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

use Udibo\OAuth2\Secret;

/** Single email verification record. The service decides expiry and the attempt limit. */
final readonly class OtpRecord
{
    /** Persist a digest and the verification budget, never the delivered digits. */
    public function __construct(
        /** Unique record identifier. */
        public string $id,
        /** Email key canonicalized by the caller. */
        public string $email,
        /** Operation for which the code was issued. */
        public string $purpose,
        /** Digest bound to the email and purpose. */
        #[\SensitiveParameter]
        public Secret $codeHash,
        /** Exclusive expiration instant. */
        public \DateTimeImmutable $expiresAt,
        /** Guesses already charged. */
        public int $attempts,
        /** Maximum guesses including the successful one. */
        public int $maxAttempts,
        /** Issuance time used to order overlapping deliveries. */
        public \DateTimeImmutable $createdAt,
        /** Immutable account identifier this code was issued for, when account-bound. */
        public ?string $subject = null,
    ) {
        if ($id === '' || $codeHash->expose() === '' || $maxAttempts < 1 || $attempts < 0) {
            throw new \InvalidArgumentException('Invalid one-time code record');
        }
    }

    /** @internal Return a detached snapshot. */
    public function withAttempts(int $attempts): self
    {
        return new self($this->id, $this->email, $this->purpose, $this->codeHash, $this->expiresAt, $attempts, $this->maxAttempts, $this->createdAt, $this->subject);
    }
}

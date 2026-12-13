<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

use Udibo\OAuth2\{ClientInterface,GrantType,RefreshToken,UserInterface};

/**
 * Policy for a single-use refresh token family.
 * @template TClient of ClientInterface
 * @template TUser of UserInterface
 */
final readonly class RefreshTokenGrant
{
    /** @var list<GrantType> Grants that may start a refresh family. Rotation always remains enabled. */
    public array $issueFor;

    /**
     * @param list<GrantType> $issueFor
     * @param (\Closure(RefreshToken<TClient,TUser>):void)|null $onReuse Notification after revocation.
     * @param (\Closure(RefreshToken<TClient,TUser>,bool):void)|null $onRotatedOutRevocation
     */
    public function __construct(
        /** A replay during this period still fails but does not revoke the family. */
        public float $replayGraceSeconds = 0,
        /** Application reuse notification. */
        public ?\Closure $onReuse = null,
        /** Observe explicit revocation of a rotated credential and its family result. */
        public ?\Closure $onRotatedOutRevocation = null,
        array $issueFor = [GrantType::AuthorizationCode, GrantType::DeviceCode, GrantType::Password],
    ) {
        $enabled = [];
        foreach ($issueFor as $type) {
            if (!in_array($type, [GrantType::AuthorizationCode, GrantType::DeviceCode, GrantType::Password], true) || in_array($type, $enabled, true)) {
                throw new \InvalidArgumentException('Expected distinct end-user grants for refresh issuance');
            }
            $enabled[] = $type;
        }
        $this->issueFor = $enabled;
        if (!is_finite($replayGraceSeconds) || $replayGraceSeconds < 0) {
            throw new \InvalidArgumentException('Invalid replay grace');
        }
    }

    /** Bound an access or refresh expiry before signing. Null means no deadline of that kind. */
    public static function capAtFamilyExpiry(?\DateTimeImmutable $expiry, ?\DateTimeImmutable $familyExpiresAt): ?\DateTimeImmutable
    {
        return $familyExpiresAt !== null && ($expiry === null || $familyExpiresAt < $expiry) ? $familyExpiresAt : $expiry;
    }
}

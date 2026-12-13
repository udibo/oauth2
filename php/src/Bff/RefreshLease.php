<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bff;

use Udibo\OAuth2\Secret;

/** @internal A lease cannot escape its callback, including by cloning it. */
final class RefreshLease implements RefreshLeaseInterface
{
    /** @param \Closure(SessionData):Secret $write
     * @param \Closure(string):bool $remove */
    public function __construct(#[\SensitiveParameter] private ?\Closure $write, #[\SensitiveParameter] private ?\Closure $remove) {}
    public function __clone()
    {
        throw new \LogicException('A refresh lease cannot be copied');
    }
    public function close(): void
    {
        $this->write = null;
        $this->remove = null;
    }
    public function update(#[\SensitiveParameter] SessionData $session): Secret
    {
        return ($this->write ?? throw new \LogicException('Refresh lease ended'))($session);
    }
    public function destroy(#[\SensitiveParameter] string $refreshToken): bool
    {
        return ($this->remove ?? throw new \LogicException('Refresh lease ended'))($refreshToken);
    }
}

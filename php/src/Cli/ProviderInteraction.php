<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Cli;

use Udibo\OAuth2\UserInterface;

/** @internal Request-local browser facts and interaction requested by the grant. */
final class ProviderInteraction
{
    public ?string $form = null;
    public bool $ended = false;
    public function __construct(public readonly ?UserInterface $user, public readonly ?\DateTimeImmutable $time, public readonly bool $fresh, public readonly ?bool $approved) {}
}

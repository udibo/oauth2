<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Server;

/** @internal Distinguish the transport size limit from malformed request fields. */
final class BodyTooLarge extends \RuntimeException {}

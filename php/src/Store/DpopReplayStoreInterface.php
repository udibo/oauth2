<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Store;

/** Shared atomic replay protection for RFC 9449 proofs. */
interface DpopReplayStoreInterface extends ReplayStoreInterface {}

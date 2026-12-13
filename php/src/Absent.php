<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Marker for fields in spec/presence.yaml where null has its own meaning. */
enum Absent
{
    /** The request or record omitted this member. */
    case Value;
}

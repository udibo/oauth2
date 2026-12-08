"""The OAuth 2.0 client.

The stores a client is built from are here; the client itself follows in
later releases.
"""

from udibo.oauth2.client.discovery_cache import (
    DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES,
    DEFAULT_DISCOVERY_TTL,
    DiscoveryCache,
    DiscoveryCacheEntry,
    MemoryDiscoveryCache,
)

__all__ = [
    "DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES",
    "DEFAULT_DISCOVERY_TTL",
    "DiscoveryCache",
    "DiscoveryCacheEntry",
    "MemoryDiscoveryCache",
]

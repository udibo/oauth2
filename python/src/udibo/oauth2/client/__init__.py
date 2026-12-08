"""The OAuth 2.0 client.

The stores a client is built from are here; the client itself follows in
later releases.
"""

from udibo.oauth2.client.discovery_cache import (
    DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES,
    DEFAULT_DISCOVERY_TTL,
    DiscoveryCache,
    DiscoveryCacheEntry,
    DiscoveryLoader,
    MemoryDiscoveryCache,
)
from udibo.oauth2.client.storage import (
    DEFAULT_AUTH_REQUEST_TTL,
    DEFAULT_MAX_AUTH_REQUESTS,
    AuthRequestRecord,
    AuthRequestStorage,
    MemoryAuthRequestStorage,
    StoredAuthRequestRecord,
    restore_auth_request_record,
    stored_auth_request_record,
)

__all__ = [
    "DEFAULT_AUTH_REQUEST_TTL",
    "DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES",
    "DEFAULT_DISCOVERY_TTL",
    "DEFAULT_MAX_AUTH_REQUESTS",
    "AuthRequestRecord",
    "AuthRequestStorage",
    "DiscoveryCache",
    "DiscoveryCacheEntry",
    "DiscoveryLoader",
    "MemoryAuthRequestStorage",
    "MemoryDiscoveryCache",
    "StoredAuthRequestRecord",
    "restore_auth_request_record",
    "stored_auth_request_record",
]

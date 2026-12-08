"""The authorization server and resource server, and the checks they share.

Only redirect URI registration and matching are here so far; the servers
follow in later releases. :mod:`udibo.oauth2.server.public_suffix` holds the
bundled Public Suffix List, kept separate so a server that never accepts
wildcard redirect URIs does not load it.
"""

from udibo.oauth2.server.redirect_uri import (
    IsPublicSuffix,
    RedirectUriPatternRule,
    RedirectUriPatternViolation,
    check_redirect_uri_pattern,
    is_redirect_uri_pattern,
    match_redirect_uri,
)

__all__ = [
    "IsPublicSuffix",
    "RedirectUriPatternRule",
    "RedirectUriPatternViolation",
    "check_redirect_uri_pattern",
    "is_redirect_uri_pattern",
    "match_redirect_uri",
]

"""The development identity provider's HTML: sign-in, consent, status and message pages.

The markup is hand-written with no client-side JavaScript, so the pages
render the same in a browser and in a test. Every control a test needs
carries a stable ``id`` and ``name``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Final

from udibo.oauth2.cli._idp._config import DevIdpClientConfig, DevIdpUserConfig
from udibo.oauth2.http import Response

__all__ = [
    "PAGE_SECURITY_HEADERS",
    "consent_page",
    "html_response",
    "login_page",
    "message_page",
    "status_page",
]

_STYLE: Final = """
  :root { color-scheme: light dark; }
  body {
    font: 16px/1.5 system-ui, sans-serif;
    margin: 0 auto; padding: 2rem 1.25rem; max-width: 40rem;
  }
  h1 { font-size: 1.5rem; margin: 0 0 0.25rem; }
  h2 { font-size: 1.05rem; margin: 1.75rem 0 0.5rem; }
  .banner {
    border: 1px solid currentColor; border-radius: 6px;
    padding: 0.5rem 0.75rem; margin-bottom: 1.5rem;
    font-size: 0.85rem; font-weight: 600; letter-spacing: 0.02em;
  }
  label { display: block; margin: 0.75rem 0 0.25rem; font-size: 0.9rem; }
  input {
    width: 100%; padding: 0.5rem; font: inherit;
    border: 1px solid currentColor; border-radius: 4px; background: transparent;
  }
  button {
    font: inherit; padding: 0.5rem 1rem; margin: 1rem 0.5rem 0 0;
    border: 1px solid currentColor; border-radius: 4px;
    background: transparent; cursor: pointer;
  }
  .error { font-weight: 600; margin-top: 1rem; }
  ul { padding-left: 1.25rem; }
  li { margin: 0.25rem 0; }
  code, .mono { font-family: ui-monospace, monospace; font-size: 0.9em; }
  .quick { display: flex; flex-wrap: wrap; gap: 0.5rem; }
  .quick button { margin: 0; }
  footer { margin-top: 2rem; font-size: 0.85rem; opacity: 0.75; }
"""


def _escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#39;")
    )


def _layout(title: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{_escape(title)}</title>
<style>{_STYLE}</style>
</head>
<body>
<p class="banner" id="dev-only-banner">Development identity provider — never
expose this to a network you do not control.</p>
{body}
<footer>udibo-oauth2 <code>idp dev</code> · in-memory, no persistence</footer>
</body>
</html>
"""


PAGE_SECURITY_HEADERS: Final[Mapping[str, str]] = {
    "content-security-policy": (
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    ),
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
}
"""Headers every page carries: no scripts, no framing, no sniffing, no referrer.

There is deliberately no ``form-action``: browsers apply it to the redirect
that follows the sign-in and consent posts, which would block the redirect
back to the client.
"""


def html_response(
    html: str, status: int = 200, headers: Sequence[tuple[str, str]] = ()
) -> Response:
    """``html`` as a response with the headers a browser and a test expect."""
    fixed = {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        **PAGE_SECURITY_HEADERS,
    }
    kept = tuple((name, value) for name, value in headers if name.lower() not in fixed)
    return Response(status=status, headers=(*kept, *fixed.items()), body=html.encode("utf-8"))


def login_page(
    *,
    return_to: str,
    users: Sequence[DevIdpUserConfig],
    quick_sign_in: bool,
    form_token: str,
    error: str | None = None,
) -> str:
    """The sign-in page.

    It submits to ``POST /login`` with ``username`` and ``password``, or
    ``as=<username>`` from a one-click button, and the ``form_token`` it
    was rendered with.
    """
    quick = ""
    if users and quick_sign_in:
        buttons = "\n".join(
            f'  <button type="submit" name="as" value="{_escape(user.username)}" '
            f'form="sign-in-form">Sign in as {_escape(user.username)}</button>'
            for user in users
        )
        quick = f"""
<h2>Seeded users</h2>
<div class="quick">
{buttons}
</div>
"""
    message = f'<p class="error" id="sign-in-error">{_escape(error)}</p>' if error else ""
    return _layout(
        "Sign in",
        f"""
<h1>Sign in</h1>
{message}
<form method="post" action="/login" id="sign-in-form">
  <input type="hidden" name="return_to" value="{_escape(return_to)}">
  <input type="hidden" name="form_token" value="{_escape(form_token)}">
  <label for="username">Username</label>
  <input id="username" name="username" autocomplete="username" autofocus>
  <label for="password">Password</label>
  <input id="password" name="password" type="password"
    autocomplete="current-password">
  <button type="submit" id="sign-in">Sign in</button>
</form>
{quick}
""",
    )


def consent_page(
    *, client_id: str, scope: str | None, username: str, return_to: str, form_token: str
) -> str:
    """The consent screen; it posts ``decision=approve`` or ``decision=deny`` to ``/consent``."""
    requested = _escape(scope) if scope else "(no scope requested)"
    return _layout(
        "Authorize application",
        f"""
<h1>Authorize application</h1>
<p><span class="mono">{_escape(client_id)}</span> wants to access your
account as <span class="mono">{_escape(username)}</span>.</p>
<h2>Requested scope</h2>
<p class="mono" id="requested-scope">{requested}</p>
<form method="post" action="/consent" id="consent-form">
  <input type="hidden" name="return_to" value="{_escape(return_to)}">
  <input type="hidden" name="form_token" value="{_escape(form_token)}">
  <button type="submit" name="decision" value="approve" id="approve">
    Approve
  </button>
  <button type="submit" name="decision" value="deny" id="deny">Deny</button>
</form>
""",
    )


def status_page(
    *, issuer: str, users: Sequence[DevIdpUserConfig], clients: Sequence[DevIdpClientConfig]
) -> str:
    """The page served at ``/``: what is seeded and where the endpoints are."""
    user_list = "\n".join(
        f"""  <li><span class="mono">{_escape(user.username)}</span> · sub
    <span class="mono">{_escape(user.id)}</span></li>"""
        for user in users
    )
    client_list = "\n".join(
        f'  <li><span class="mono">{_escape(client.id)}</span>'
        f"{' · confidential client' if client.secret else ' · public client'}"
        f'<br>redirect URIs: <span class="mono">'
        f"{', '.join(map(_escape, client.redirect_uris)) or '(none)'}"
        f'</span><br>grants: <span class="mono">{", ".join(map(_escape, client.grants))}'
        "</span></li>"
        for client in clients
    )
    return _layout(
        "Development identity provider",
        f"""
<h1>Development identity provider</h1>
<p>Issuer <span class="mono">{_escape(issuer)}</span></p>
<h2>Endpoints</h2>
<ul>
  <li><a href="/.well-known/openid-configuration">
    /.well-known/openid-configuration</a></li>
  <li><a href="/jwks">/jwks</a></li>
  <li><span class="mono">/authorize</span>,
    <span class="mono">/token</span>,
    <span class="mono">/userinfo</span>,
    <span class="mono">/revoke</span>,
    <span class="mono">/introspect</span></li>
  <li><span class="mono">/login</span>,
    <span class="mono">/end_session</span>
    (also served at <span class="mono">/logout</span>)</li>
</ul>
<p>Passwords and client secrets are printed in the startup banner, not
here.</p>
<h2>Users</h2>
<ul>
{user_list or "  <li>(none seeded)</li>"}
</ul>
<h2>Clients</h2>
<ul>
{client_list or "  <li>(none registered)</li>"}
</ul>
<h2>Test control surface</h2>
<ul>
  <li><span class="mono">POST /__admin/reset</span> — drop every session,
    code, and token</li>
  <li><span class="mono">POST /__admin/session</span> — sign a user in
    without the form</li>
  <li><span class="mono">POST /__admin/tokens</span> — mint tokens without
    the browser</li>
  <li><span class="mono">GET /__admin/state</span> — what is seeded right
    now</li>
</ul>
""",
    )


def message_page(title: str, message: str) -> str:
    """A terminal page for a flow that ended without a redirect."""
    return _layout(
        title,
        f"""
<h1>{_escape(title)}</h1>
<p id="message">{_escape(message)}</p>
<p><a href="/">Back to the status page</a></p>
""",
    )

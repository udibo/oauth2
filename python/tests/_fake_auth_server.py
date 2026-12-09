"""A scripted authorization server behind an ``HttpTransport``, for client tests.

It implements just enough of the protocol for a client to complete real
round trips (PKCE is checked, refresh tokens rotate, device codes wait) and
records every request, so a test can check what the client sent. ``override``
answers a path with a fixed response or a function instead.
"""

from __future__ import annotations

import base64
import hashlib
import itertools
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ada_url import URL

from udibo.oauth2._crypto.encoding import encode_base64url
from udibo.oauth2._crypto.jose import generate_signing_key, sign_jwt
from udibo.oauth2.basic_auth import try_parse_basic_auth
from udibo.oauth2.http import Request, Response
from udibo.oauth2.text import decode_form
from udibo.oauth2.transport import HttpLimits

ISSUER = "https://auth.example.com"
AUTHORIZE_URL = f"{ISSUER}/authorize"
TOKEN_URL = f"{ISSUER}/token"
REVOKE_URL = f"{ISSUER}/revoke"
INTROSPECT_URL = f"{ISSUER}/introspect"
DEVICE_URL = f"{ISSUER}/device_authorization"
USERINFO_URL = f"{ISSUER}/userinfo"
END_SESSION_URL = f"{ISSUER}/logout"
JWKS_URL = f"{ISSUER}/jwks"
REDIRECT_URI = "https://app.example.com/callback"
NOW = datetime(2026, 1, 1, tzinfo=UTC)

Handler = Callable[[Request], "Response | Awaitable[Response]"]


def json_response(status: int, body: object, headers: dict[str, str] | None = None) -> Response:
    return Response(
        status=status,
        headers=(
            ("content-type", "application/json"),
            *(headers or {}).items(),
        ),
        body=json.dumps(body).encode(),
    )


def unsigned_jwt(payload: dict[str, Any]) -> str:
    header = encode_base64url(json.dumps({"alg": "ES256", "typ": "JWT"}).encode())
    body = encode_base64url(json.dumps(payload).encode())
    return f"{header}.{body}.c2ln"


ID_TOKEN_KEY = generate_signing_key("ES256")
"""The key the fake server signs its ID tokens with; its JWKS is :data:`ID_TOKEN_JWKS`."""

ID_TOKEN_JWKS: dict[str, Any] = {"keys": [dict(ID_TOKEN_KEY.public_jwk)]}


def signed_jwt(payload: dict[str, Any], header: dict[str, Any] | None = None) -> str:
    """Sign ``payload`` with :data:`ID_TOKEN_KEY`."""
    return sign_jwt(ID_TOKEN_KEY, payload, header)


def id_token(**claims: Any) -> str:
    """A signed ID token from :data:`ISSUER` for client ``app``, valid at :data:`NOW`."""
    return signed_jwt(
        {
            "iss": ISSUER,
            "aud": "app",
            "exp": int(NOW.timestamp()) + 3600,
            "iat": int(NOW.timestamp()),
            **claims,
        }
    )


def form_of(request: Request) -> dict[str, str]:
    return dict(decode_form(request.body.decode()))


def query_of(url: str) -> dict[str, str]:
    return dict(decode_form(URL(url).search.removeprefix("?")))


@dataclass
class _Grant:
    challenge: str
    client_id: str
    redirect_uri: str | None
    scope: str | None


@dataclass
class FakeAuthServer:
    """Answers the client's requests; see the module docstring."""

    client_id: str = "app"
    client_secret: str | None = None
    id_token_claims: dict[str, Any] | None = None
    issue_refresh_tokens: bool = True
    token_type: str = "Bearer"
    expires_in: int | None = 3600
    pending_polls: int = 0
    slow_down_polls: int = 0
    requests: list[Request] = field(default_factory=list[Request])
    overrides: dict[str, Handler] = field(default_factory=dict[str, Handler])
    metadata: dict[str, Any] = field(default_factory=dict[str, Any])
    _codes: dict[str, _Grant] = field(default_factory=dict[str, _Grant])
    _refresh_tokens: set[str] = field(default_factory=set[str])
    _access_tokens: set[str] = field(default_factory=set[str])
    _revoked: set[str] = field(default_factory=set[str])
    _counter: itertools.count[int] = field(default_factory=itertools.count)

    def __post_init__(self) -> None:
        self.metadata = {
            "issuer": ISSUER,
            "authorization_endpoint": AUTHORIZE_URL,
            "token_endpoint": TOKEN_URL,
            "revocation_endpoint": REVOKE_URL,
            "introspection_endpoint": INTROSPECT_URL,
            "device_authorization_endpoint": DEVICE_URL,
            "userinfo_endpoint": USERINFO_URL,
            "end_session_endpoint": END_SESSION_URL,
            "jwks_uri": JWKS_URL,
            **self.metadata,
        }

    def override(self, path: str, handler: Handler | Response) -> None:
        if isinstance(handler, Response):
            fixed = handler

            def answer(_request: Request) -> Response:
                return fixed

            self.overrides[path] = answer
        else:
            self.overrides[path] = handler

    def requests_to(self, path: str) -> list[Request]:
        return [r for r in self.requests if URL(r.url).pathname == path]

    def authorize(self, authorize_url: str, *, iss: str | None = None) -> str:
        """Approve the sign-in at ``authorize_url`` and return the callback's query string."""
        query = query_of(authorize_url)
        code = f"code-{next(self._counter)}"
        self._codes[code] = _Grant(
            challenge=query["code_challenge"],
            client_id=query["client_id"],
            redirect_uri=query.get("redirect_uri"),
            scope=query.get("scope"),
        )
        callback = f"code={code}&state={query['state']}"
        return callback if iss is None else f"{callback}&iss={iss}"

    def mint_refresh_token(self) -> str:
        token = f"refresh-{next(self._counter)}"
        self._refresh_tokens.add(token)
        return token

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        self.requests.append(request)
        path = URL(request.url).pathname
        handler = self.overrides.get(path)
        if handler is not None:
            result = handler(request)
            return await result if isinstance(result, Awaitable) else result
        return self._serve(path, request)

    def _serve(self, path: str, request: Request) -> Response:
        routes: dict[str, Callable[[Request], Response]] = {
            "/.well-known/oauth-authorization-server": lambda _r: json_response(200, self.metadata),
            "/token": self._token,
            "/revoke": lambda _r: Response(status=200),
            "/introspect": self._introspect,
            "/device_authorization": self._device,
            "/userinfo": self._userinfo,
            "/jwks": lambda _r: json_response(200, ID_TOKEN_JWKS),
        }
        route = routes.get(path)
        if route is None:
            return json_response(404, {"error": "not_found"})
        return route(request)

    def _client_ok(self, request: Request, form: dict[str, str]) -> bool:
        basic = try_parse_basic_auth(request.header("authorization"))
        if self.client_secret is None:
            return basic is None and form.get("client_id") == self.client_id
        if basic is not None:
            return basic.name == self.client_id and basic.secret.expose() == (self.client_secret)
        return (
            form.get("client_id") == self.client_id
            and form.get("client_secret") == self.client_secret
        )

    def _tokens(self, scope: str | None) -> Response:
        access = f"access-{next(self._counter)}"
        self._access_tokens.add(access)
        body: dict[str, Any] = {"access_token": access, "token_type": self.token_type}
        if self.expires_in is not None:
            body["expires_in"] = self.expires_in
        if scope:
            body["scope"] = scope
        if self.issue_refresh_tokens:
            body["refresh_token"] = self.mint_refresh_token()
        if self.id_token_claims is not None:
            body["id_token"] = signed_jwt(
                {
                    "iss": ISSUER,
                    "aud": self.client_id,
                    "exp": int(NOW.timestamp()) + 3600,
                    "iat": int(NOW.timestamp()),
                    **self.id_token_claims,
                }
            )
        return json_response(200, body, {"cache-control": "no-store"})

    def _token(self, request: Request) -> Response:
        form = form_of(request)
        grant_type = form.get("grant_type")
        if grant_type != "urn:ietf:params:oauth:grant-type:device_code" and not self._client_ok(
            request, form
        ):
            return json_response(401, {"error": "invalid_client"})
        if grant_type == "authorization_code":
            grant = self._codes.pop(form.get("code", ""), None)
            verifier = form.get("code_verifier", "")
            challenge = encode_base64url(hashlib.sha256(verifier.encode()).digest())
            if (
                grant is None
                or grant.challenge != challenge
                or grant.redirect_uri != form.get("redirect_uri")
            ):
                return json_response(400, {"error": "invalid_grant"})
            return self._tokens(grant.scope)
        if grant_type == "refresh_token":
            token = form.get("refresh_token", "")
            if token not in self._refresh_tokens:
                return json_response(400, {"error": "invalid_grant"})
            self._refresh_tokens.discard(token)
            return self._tokens(None)
        if grant_type == "client_credentials":
            return self._tokens(form.get("scope"))
        if grant_type == "urn:ietf:params:oauth:grant-type:device_code":
            if self.slow_down_polls:
                self.slow_down_polls -= 1
                return json_response(400, {"error": "slow_down"})
            if self.pending_polls:
                self.pending_polls -= 1
                return json_response(400, {"error": "authorization_pending"})
            return self._tokens(None)
        return json_response(400, {"error": "unsupported_grant_type"})

    def _introspect(self, request: Request) -> Response:
        form = form_of(request)
        token = form.get("token", "")
        active = token in self._access_tokens and token not in self._revoked
        return json_response(200, {"active": active, **({"client_id": "app"} if active else {})})

    def _device(self, request: Request) -> Response:
        return json_response(
            200,
            {
                "device_code": "device-1",
                "user_code": "ABCD-EFGH",
                "verification_uri": f"{ISSUER}/device",
                "expires_in": 1800,
                "interval": 5,
            },
        )

    def _userinfo(self, request: Request) -> Response:
        authorization = request.header("authorization") or ""
        scheme, _, token = authorization.partition(" ")
        if scheme not in ("Bearer", "DPoP") or token not in self._access_tokens:
            return Response(
                status=401, headers=(("www-authenticate", 'Bearer error="invalid_token"'),)
            )
        return json_response(200, {"sub": "user-1", "name": "Ada"})


def basic(client_id: str, secret: str) -> str:
    return "Basic " + base64.b64encode(f"{client_id}:{secret}".encode()).decode()

"""The Python server harness for the language-neutral conformance suite.

The authorization server and a protected resource behind the server control
API that ``conformance/HARNESS.md`` defines, mirroring
``typescript/conformance/harness.ts``. The protocol endpoints are served by
``AuthorizationServer.asgi_app`` and ``ResourceServer.asgi_middleware``; a small
bridge runs that ASGI app on aiohttp's server, which also serves the control
API. Run it from ``python/`` with ``uv run python conformance/server_harness.py``;
it prints ``Listening on <url>``.

A seed with ``signing_keys`` turns OpenID Connect on: ID tokens, JWKS,
UserInfo, end session and JWT access tokens.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import math
import os
import signal
import threading
import uuid
from collections.abc import Awaitable, Callable, MutableMapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from urllib.parse import urlencode

from _frameworks import Framework, WsgiApp, django_app, run_wsgi
from aiohttp import web

from udibo.oauth2 import (
    AccessTokenFormat,
    ActorClaim,
    AuthenticationContext,
    Client,
    OAuth2Error,
    Scope,
    User,
)
from udibo.oauth2.asgi import Message, Receive, Send
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    ASGI_CONTEXT_KEY,
    TOKEN_EXCHANGE_GRANT_TYPE,
    AuthenticatedUser,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    AuthorizeAuthenticationRequest,
    ClientCredentialsGrant,
    ConsentDecision,
    DeviceAuthorizationGrant,
    DpopNonceOptions,
    DpopOptions,
    Form,
    MemoryDpopReplayStore,
    PasswordGrant,
    RefreshTokenGrant,
    ResourcePolicyContext,
    ResourceServer,
    ResourceServerServices,
    StaticSigningKeyProvider,
    TokenExchangeGrant,
    default_token_policy,
    device_authorization_key,
    import_signing_key_jwk,
    jwt_token_generator,
    opaque_token_generator,
)
from udibo.oauth2.sync import LoopRunner
from udibo.oauth2.testing import (
    ManualClock,
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryDeviceAuthorizationService,
    MemoryTokenStore,
    MemoryUserService,
)

DEFAULT_CLOCK_SECONDS = 1767225600
"""The seed's default ``clock``, 2026-01-01T00:00:00Z, per ``conformance/HARNESS.md``."""

DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
SUPPORTED_OPTIONS = frozenset(
    {
        "resource_indicators",
        "device_code_lifetime",
        "dpop",
        "dpop_nonce",
        "require_pkce",
        "access_token_lifetime",
        "refresh_token_lifetime",
        "refresh_replay_grace",
        "faults",
        "drop_actor",
    }
)
FAULT_POINTS = frozenset(
    {
        "client_lookup",
        "token_lookup",
        "can_introspect",
        "introspection_claims",
        "token_policy",
        "user_claims",
    }
)
TYPED_GRANTS = frozenset(
    {
        "authorization_code",
        "refresh_token",
        "client_credentials",
        "password",
        TOKEN_EXCHANGE_GRANT_TYPE,
        DEVICE_CODE_GRANT_TYPE,
    }
)

AsgiScope = MutableMapping[str, Any]
AsgiApp = Callable[[AsgiScope, Receive, Send], Awaitable[None]]


class UnsupportedSeedError(Exception):
    """A seed this harness cannot honour; the reset answers ``400``."""


@dataclass(frozen=True, slots=True, kw_only=True)
class HarnessUser(User):
    """A seeded user with its OpenID Connect claims."""

    claims: dict[str, Any] = field(default_factory=dict[str, Any])


def claims_for(user: HarnessUser, scope: Scope | None) -> dict[str, object]:
    """The seeded claims ``scope`` releases: ``profile`` and ``email`` members."""
    granted: set[str] = set() if scope is None else set(scope)
    released: dict[str, object] = {}
    if "profile" in granted:
        for key in ("name", "given_name", "family_name", "preferred_username"):
            if key in user.claims:
                released[key] = user.claims[key]
    if "email" in granted:
        for key in ("email", "email_verified"):
            if key in user.claims:
                released[key] = user.claims[key]
    return released


def _object(value: object) -> dict[str, Any]:
    """``value`` when it is a JSON object, else an empty one."""
    if not isinstance(value, dict):
        return {}
    entries: dict[str, Any] = value  # pyright: ignore[reportUnknownVariableType]
    return entries


def _array(value: object) -> list[Any]:
    """``value`` when it is a JSON array, else an empty one."""
    if not isinstance(value, list):
        return []
    items: list[Any] = value  # pyright: ignore[reportUnknownVariableType]
    return items


# Faults --------------------------------------------------------------------------


@dataclass(slots=True)
class Fault:
    """How one fault point fails: ``after`` calls succeed, then ``times`` fail (all when unset)."""

    spec: dict[str, Any]
    calls: int = 0

    def strikes(self) -> bool:
        """Whether this call fails; counts down ``times`` when set."""
        call = self.calls
        self.calls += 1
        after = _as_int(self.spec.get("after")) or 0
        times = _as_int(self.spec.get("times"))
        return call >= after and (times is None or call < after + times)

    def error(self) -> Exception:
        """The exception a failing call raises."""
        if self.spec.get("plain") is True:
            return RuntimeError("harness fault")
        headers = self.spec.get("headers")
        return OAuth2Error(
            "harness fault",
            code=str(self.spec.get("error")),
            status=_as_int(self.spec.get("status")),
            headers=tuple(cast("dict[str, str]", headers).items())
            if isinstance(headers, dict)
            else None,
        )


def faults_of(options: dict[str, Any]) -> dict[str, Fault]:
    """The seeded faults, by name."""
    faults: dict[str, Fault] = {}
    given: object = options.get("faults") or {}
    if not isinstance(given, dict):
        raise UnsupportedSeedError("options.faults must be an object")
    for point, spec in cast("dict[str, Any]", given).items():
        if point not in FAULT_POINTS:
            raise UnsupportedSeedError(f"fault point {point}")
        faults[point] = Fault(cast("dict[str, Any]", spec))
    return faults


class Failing:
    """``target``, with ``methods`` raising while ``fault`` strikes."""

    def __init__(self, target: object, methods: tuple[str, ...], fault: Fault) -> None:
        self._target = target
        self._methods = methods
        self._fault = fault

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._target, name)
        if name not in self._methods or not callable(value):
            return value
        method = cast("Callable[..., Awaitable[Any]]", value)
        fault = self._fault

        async def failing(*args: Any) -> Any:
            if fault.strikes():
                raise fault.error()
            return await method(*args)

        return failing


def failing(target: Any, methods: tuple[str, ...], fault: Fault | None) -> Any:
    """``target`` with ``methods`` failing per ``fault``; ``target`` itself without one."""
    return target if fault is None else Failing(target, methods, fault)


class Dropping:
    """``target``, with ``method``'s answer losing its actor (``options.drop_actor``)."""

    def __init__(self, target: object, method: str) -> None:
        self._target = target
        self._method = method

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._target, name)
        if name != self._method:
            return value
        method = cast("Callable[..., Awaitable[Any]]", value)

        async def dropping(*args: Any) -> Any:
            found = await method(*args)
            return None if found is None else replace(found, actor=None)

        return dropping


class FaultyPolicy:
    """The token policy, with ``accepted_scope`` raising while the fault strikes."""

    def __init__(self, inner: Any, fault: Fault) -> None:
        self._inner = inner
        self._fault = fault

    async def accepted_scope(self, *args: Any) -> Any:
        """Fails per the fault, else delegates."""
        if self._fault.strikes():
            raise self._fault.error()
        return await self._inner.accepted_scope(*args)

    async def access_token_expires_at(self, *args: Any) -> Any:
        """Fails per the fault, else delegates."""
        return await self._inner.access_token_expires_at(*args)

    async def refresh_token_expires_at(self, *args: Any) -> Any:
        """Fails per the fault, else delegates."""
        return await self._inner.refresh_token_expires_at(*args)

    async def refresh_token_family_expires_at(self, *args: Any) -> Any:
        """Fails per the fault, else delegates."""
        return await self._inner.refresh_token_family_expires_at(*args)


# Seeds ---------------------------------------------------------------------------


def _as_int(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def check_supported(seed: dict[str, Any]) -> None:
    """Raise ``UnsupportedSeedError`` for a seed this harness cannot honour."""
    random = seed.get("random")
    if random is not None and random != "system":
        raise UnsupportedSeedError("random: deterministic randomness needs the test seam from #290")
    for key in _object(seed.get("options")):
        if key not in SUPPORTED_OPTIONS:
            raise UnsupportedSeedError(f"option {key} is not supported by this harness yet")
    for client in map(_object, _array(seed.get("clients"))):
        for grant in _array(client.get("grant_types")):
            if grant not in TYPED_GRANTS:
                raise UnsupportedSeedError(f"grant {grant} is not supported by this harness yet")
        if client.get("audience") is not None:
            raise UnsupportedSeedError("client audience is not supported by this harness yet")
        if client.get("scopes") is not None:
            raise UnsupportedSeedError("per-client scopes are not supported by this harness yet")
        if (
            client.get("dpop_bound_access_tokens")
            and _object(seed.get("options")).get("dpop") is not True
        ):
            raise UnsupportedSeedError("dpop_bound_access_tokens needs options.dpop")


def actor_of(value: object) -> object:
    """An ``ActorClaim`` for a well-shaped seed actor; anything else is passed on unchecked."""
    given = _object(value)
    if (
        not isinstance(value, dict)
        or set(given) - {"sub", "client_id", "act"}
        or "sub" not in given
        or "client_id" not in given
    ):
        return value  # pyright: ignore[reportUnknownVariableType]
    act = given.get("act")
    nested = None if act is None else actor_of(act)
    return ActorClaim(sub=given["sub"], client_id=given["client_id"], act=cast("Any", nested))


def login_required(
    request: Request, authentication: AuthorizeAuthenticationRequest[Any], issuer: str
) -> Response:
    """The redirect an authorization request gets when nobody is signed in."""
    state = request_state(request)
    pairs = [("error", "login_required")]
    if state is not None:
        pairs.append(("state", state))
    pairs.append(("iss", issuer))
    separator = "&" if "?" in authentication.redirect_uri else "?"
    location = f"{authentication.redirect_uri}{separator}{urlencode(pairs)}"
    return Response(status=302, headers=(("location", location), ("cache-control", "no-store")))


def request_state(request: Request) -> str | None:
    """The ``state`` parameter of an authorization request."""
    if request.method == "POST":
        return Form.decode(request.body.decode("utf-8", "replace")).get("state")
    query = request.url.partition("?")[2].partition("#")[0]
    return Form.decode(query).get("state")


def dpop_options(require_nonce: bool, clock: ManualClock) -> DpopOptions:
    """DPoP options for the seed, with a fixed nonce when one is required."""
    nonce = str(uuid.uuid4())

    def issue() -> str:
        return nonce

    def check(value: str) -> bool:
        return value == nonce

    return DpopOptions(
        replay_store=MemoryDpopReplayStore(clock=clock),
        nonce=DpopNonceOptions(issue=issue, check=check) if require_nonce else None,
    )


@dataclass(slots=True)
class Built:
    """One seeded server: its ASGI app, clock, login block and device decisions."""

    app: AsgiApp
    clock: ManualClock
    login: dict[str, Any]
    devices: MemoryDeviceAuthorizationService[Client, HarnessUser]
    users: MemoryUserService[HarnessUser]
    wsgi: WsgiApp | None = None

    async def decide_device(self, decision: dict[str, Any]) -> str | None:
        """Approve or deny a pending device code; a problem string when it cannot."""
        user_code = decision.get("user_code")
        if not isinstance(user_code, str):
            return "user_code must be a string"
        authorization = await self.devices.get_by_user_code(user_code)
        if authorization is None:
            return "unknown user_code"
        approve = decision.get("approve", "requested")
        key = device_authorization_key(authorization)
        if approve == "deny":
            await self.devices.deny(key)
            return None
        user_id = decision.get("user") or self.login.get("user")
        user = await self.users.get(user_id) if isinstance(user_id, str) else None
        if user is None:
            return "no user to approve as"
        scope = None if approve == "requested" else Scope(" ".join(approve))
        await self.devices.approve(key, user, scope)
        return None


async def build_from_seed(  # noqa: PLR0912, PLR0915 - mirrors buildFromSeed
    seed: dict[str, Any], origin: str, framework: Framework = Framework.ASGI
) -> Built:
    """Build a fresh server from a seed (``schema/seed.schema.json``)."""
    if not isinstance(seed.get("clients"), list):
        raise UnsupportedSeedError("clients must be a list")
    check_supported(seed)
    issuer: str = seed.get("issuer") or origin
    options: dict[str, Any] = seed.get("options") or {}
    faults = faults_of(options)
    start = _as_int(seed.get("clock"))
    clock = ManualClock(
        datetime.fromtimestamp(DEFAULT_CLOCK_SECONDS if start is None else start, UTC)
    )
    users: MemoryUserService[HarnessUser] = MemoryUserService()
    clients: MemoryClientService[Client, HarnessUser] = MemoryClientService(user_service=users)
    codes: MemoryAuthorizationCodeService[Client, HarnessUser] = MemoryAuthorizationCodeService(
        client_service=clients, user_service=users, clock=clock
    )
    device_lifetime = _as_int(options.get("device_code_lifetime"))
    devices: MemoryDeviceAuthorizationService[Client, HarnessUser] = (
        MemoryDeviceAuthorizationService(
            client_service=clients,
            user_service=users,
            clock=clock,
            **({} if device_lifetime is None else {"lifetime": timedelta(seconds=device_lifetime)}),
        )
    )
    tokens: MemoryTokenStore[Client, HarnessUser] = MemoryTokenStore(
        client_service=clients,
        user_service=users,
        authorization_code_service=codes,
        device_authorization_service=devices,
        clock=clock,
    )
    code_service: Any = codes
    token_reader: Any = tokens
    if options.get("drop_actor") == "code":
        code_service = Dropping(codes, "get")
    if options.get("drop_actor") == "token":
        token_reader = Dropping(tokens, "get_token")
    lifetimes: dict[str, timedelta] = {}
    for option in ("access_token_lifetime", "refresh_token_lifetime"):
        value = _as_int(options.get(option))
        if value is not None:
            lifetimes[option] = timedelta(seconds=value)
    token_policy: Any = default_token_policy(clock=clock, **lifetimes)
    policy_fault = faults.get("token_policy")
    if policy_fault is not None:
        token_policy = FaultyPolicy(token_policy, policy_fault)

    resources_option = options.get("resource_indicators")
    resources = (
        [str(item) for item in _array(options.get("resource_indicators"))]
        if isinstance(resources_option, list)
        else None
    )

    class SeedResourcePolicy:
        async def accepted_resource(
            self,
            _client: object,
            _user: object,
            resource: str | None,
            _scope: object,
            _context: ResourcePolicyContext,
            /,
        ) -> bool:
            return resource is None or (resources is not None and resource in resources)

    resource_policy: Any = SeedResourcePolicy() if resources is not None else None
    keys = [import_signing_key_jwk(_object(jwk)) for jwk in _array(seed.get("signing_keys"))]
    signing_keys = StaticSigningKeyProvider(keys) if keys else None
    if signing_keys is not None:

        def access_token_claims(
            user: HarnessUser, scope: Scope | None, *_rest: object
        ) -> dict[str, object]:
            return claims_for(user, scope)

        token_generator: Any = jwt_token_generator(
            signing_keys=signing_keys, issuer=issuer, clock=clock, user_claims=access_token_claims
        )
    else:
        token_generator = opaque_token_generator()
    grant_types = {
        grant
        for client in _array(seed["clients"])
        for grant in _array(_object(client).get("grant_types"))
    }
    grants: dict[str, Any] = {}
    if "authorization_code" in grant_types:
        grants["authorization_code"] = AuthorizationCodeGrant(
            allow_refresh_token="refresh_token" in grant_types,
            require_pkce=options.get("require_pkce") is not False,
            resource_indicators=resource_policy,
            clock=clock,
        )
    if "refresh_token" in grant_types:
        grants["refresh_token"] = RefreshTokenGrant(
            resource_indicators=resources is not None,
            replay_grace=timedelta(seconds=_as_int(options.get("refresh_replay_grace")) or 0),
            clock=clock,
        )
    if "client_credentials" in grant_types:
        grants["client_credentials"] = ClientCredentialsGrant(
            resource_indicators=resource_policy, clock=clock
        )
    if DEVICE_CODE_GRANT_TYPE in grant_types:
        grants["device_code"] = DeviceAuthorizationGrant(
            allow_refresh_token="refresh_token" in grant_types, clock=clock
        )
    if "password" in grant_types:
        grants["password"] = PasswordGrant(
            allow_refresh_token="refresh_token" in grant_types, clock=clock
        )
    if TOKEN_EXCHANGE_GRANT_TYPE in grant_types:
        grants["token_exchange"] = TokenExchangeGrant(
            issuer=issuer,
            resource_indicators=resource_policy,
            signing_keys=signing_keys,
            clock=clock,
        )

    services = AuthorizationServerContext(
        services=AuthorizationServerServices(
            client_service=failing(
                clients, ("get", "get_authenticated"), faults.get("client_lookup")
            ),
            token_service=failing(
                token_reader,
                ("get_token", "get_refresh_token", "get_revoked_refresh_token"),
                faults.get("token_lookup"),
            ),
            token_policy=token_policy,
            token_generator=token_generator,
            authorization_code_service=code_service,
            device_authorization_service=devices,
            user_service=users,
        ),
        issuer=issuer,
        verification_uri=f"{issuer}/device",
    )

    def resolve(_request: Request) -> AuthorizationServerContext[Client, HarnessUser]:
        return services

    dpop = (
        dpop_options(options.get("dpop_nonce") is True, clock)
        if options.get("dpop") is True
        else None
    )
    server_options: dict[str, Any] = {}
    if isinstance(seed.get("scopes"), list):
        server_options["scopes_supported"] = seed["scopes"]
    if dpop is not None:
        server_options["dpop"] = dpop
    if signing_keys is not None:
        server_options["signing_keys"] = signing_keys
    user_claims_fault = faults.get("user_claims")

    def user_claims(
        user: HarnessUser, scope: Scope | None, context: AuthenticationContext | None
    ) -> dict[str, object]:
        if user_claims_fault is not None and user_claims_fault.strikes():
            raise user_claims_fault.error()
        released = claims_for(user, scope)
        if context is not None and context.amr is not None:
            released["amr"] = list(context.amr)
        return released

    def end_session(_context: object) -> None:
        built.login = {**built.login, "user": None}

    introspect_fault = faults.get("can_introspect")
    if introspect_fault is not None:

        async def can_introspect_token(*_args: object) -> bool:
            assert introspect_fault is not None
            if introspect_fault.strikes():
                raise introspect_fault.error()
            return True

        server_options["can_introspect_token"] = can_introspect_token
    claims_fault = faults.get("introspection_claims")
    if claims_fault is not None:

        async def introspection_claims(*_args: object) -> dict[str, object]:
            assert claims_fault is not None
            if claims_fault.strikes():
                raise claims_fault.error()
            return {}

        server_options["introspection_claims"] = introspection_claims

    server: AuthorizationServer[Client, HarnessUser] = AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(**grants),
        clock=clock,
        user_claims=user_claims,
        end_session=end_session,
        **server_options,
    )
    resource_server: ResourceServer[Client, HarnessUser] = ResourceServer(
        services=ResourceServerServices(token_service=tokens),
        origin=origin,
        clock=clock,
        dpop=dpop,
    )
    # The same resource built without the dpop option, at its defaults.
    bearer_only: ResourceServer[Client, HarnessUser] = ResourceServer(
        services=ResourceServerServices(token_service=tokens),
        origin=origin,
        clock=clock,
    )
    routes = (("__resource", resource_server), ("__resource/bearer-only", bearer_only))

    for user in map(_object, _array(seed.get("users"))):
        await users.add(
            HarnessUser(
                id=user["id"], username=user["username"], claims=_object(user.get("claims"))
            ),
            user["password"],
        )
    for client in seed["clients"]:
        await clients.add(
            Client(
                id=client["id"],
                grants=tuple(client.get("grant_types") or ()),
                redirect_uris=tuple(client.get("redirect_uris") or ()),
                post_logout_redirect_uris=tuple(client.get("post_logout_redirect_uris") or ()),
                access_token_format=AccessTokenFormat(
                    client.get("access_token_format") or "opaque"
                ),
                dpop_bound_access_tokens=bool(client.get("dpop_bound_access_tokens")),
                id_token_signed_response_alg=client.get("id_token_signed_response_alg"),
                access_token_signed_response_alg=client.get("access_token_signed_response_alg"),
            ),
            client.get("secret"),
            client.get("owner_user_id"),
        )

    built = Built(
        app=_not_found_app,
        clock=clock,
        login=seed.get("login") or {"user": None},
        devices=devices,
        users=users,
    )

    async def authenticate_user(
        request: Request, authentication: AuthorizeAuthenticationRequest[Any]
    ) -> AuthenticatedUser[HarnessUser] | Response | None:
        user_id = built.login.get("user")
        user = await users.get(user_id) if isinstance(user_id, str) else None
        if user is None:
            return login_required(request, authentication, issuer)
        auth_time = _as_int(built.login.get("auth_time"))
        acr = built.login.get("acr")
        amr = built.login.get("amr")
        context = AuthenticationContext(
            auth_time=math.floor(clock.now().timestamp()) if auth_time is None else auth_time,
            acr=acr if isinstance(acr, str) else None,
            amr=tuple(cast("list[str]", amr)) if isinstance(amr, list) else None,
        )
        actor = built.login.get("actor")
        return AuthenticatedUser(
            user=user,
            authentication_context=context,
            actor=cast("Any", None if actor is None else actor_of(actor)),
        )

    async def handle_consent(*_args: object) -> ConsentDecision:
        approve = built.login.get("approve", "requested")
        if approve == "deny":
            return ConsentDecision(approved=False)
        if approve == "requested":
            return ConsentDecision(approved=True)
        return ConsentDecision(approved=True, scope=Scope(" ".join(approve)))

    oauth = server.asgi_app(authenticate_user=authenticate_user, handle_consent=handle_consent)
    protected = {f"/{path}": resource.asgi_middleware(_resource_app) for path, resource in routes}

    async def app(scope: AsgiScope, receive: Receive, send: Send) -> None:
        handler = protected.get(str(scope.get("path"))) if scope.get("type") == "http" else None
        await (handler or oauth)(scope, receive, send)

    built.app = app
    if framework is Framework.DJANGO:
        built.app = _django_app(server, routes, authenticate_user, handle_consent)
    elif framework is Framework.FLASK:
        built.wsgi = _flask_app(server, routes, authenticate_user, handle_consent)
    return built


def _resource_answer(method: str, context: Any) -> tuple[int, dict[str, object]]:
    if method not in {"GET", "HEAD"}:
        return 405, {"error": "method_not_allowed"}
    return 200, {
        "sub": None if context.user is None else context.user.id,
        "client_id": context.client.id,
        "scope": None if context.scope is None else str(context.scope),
    }


def _django_app(
    server: AuthorizationServer[Client, HarnessUser],
    resources: tuple[tuple[str, ResourceServer[Client, HarnessUser]], ...],
    authenticate_user: Any,
    handle_consent: Any,
) -> AsgiApp:
    from django.http import HttpRequest, JsonResponse  # noqa: PLC0415
    from django.urls import path  # noqa: PLC0415
    from django.views.decorators.csrf import csrf_exempt  # noqa: PLC0415

    from udibo.oauth2 import django as adapter  # noqa: PLC0415

    async def resource(request: HttpRequest) -> JsonResponse:
        status, body = _resource_answer(str(request.method), adapter.get_context(request))
        return JsonResponse(body, status=status)

    patterns = [
        *adapter.authorization_server_urls(
            server, authenticate_user=authenticate_user, handle_consent=handle_consent
        ),
        *(
            path(route, csrf_exempt(adapter.protect(resource_server)(resource)))
            for route, resource_server in resources
        ),
    ]
    return django_app(patterns)


def _flask_app(
    server: AuthorizationServer[Client, HarnessUser],
    resources: tuple[tuple[str, ResourceServer[Client, HarnessUser]], ...],
    authenticate_user: Any,
    handle_consent: Any,
) -> WsgiApp:
    from flask import Flask, jsonify, request  # noqa: PLC0415
    from flask import Response as FlaskResponse  # noqa: PLC0415

    from udibo.oauth2 import flask as adapter  # noqa: PLC0415

    runner = LoopRunner(asyncio.get_running_loop())
    app = Flask("udibo_oauth2_conformance")
    app.register_blueprint(
        adapter.authorization_server_blueprint(
            server,
            authenticate_user=authenticate_user,
            handle_consent=handle_consent,
            runner=runner,
        )
    )

    def resource() -> FlaskResponse:
        status, body = _resource_answer(request.method, adapter.get_context())
        answer = jsonify(body)
        answer.status_code = status
        return answer

    for route, resource_server in resources:
        app.add_url_rule(
            f"/{route}",
            endpoint=route,
            view_func=adapter.protect(resource_server, runner=runner)(resource),
            methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            provide_automatic_options=False,
        )
    return app.wsgi_app


async def _resource_app(scope: AsgiScope, _receive: Receive, send: Send) -> None:
    if scope.get("method") not in {"GET", "HEAD"}:
        await _send_json(send, 405, {"error": "method_not_allowed"})
        return
    context = scope[ASGI_CONTEXT_KEY]
    await _send_json(
        send,
        200,
        {
            "sub": None if context.user is None else context.user.id,
            "client_id": context.client.id,
            "scope": None if context.scope is None else str(context.scope),
        },
    )


async def _not_found_app(
    _scope: AsgiScope, _receive: Receive, send: Send
) -> None:  # pragma: no cover
    await _send_json(send, 404, {})


async def _send_json(send: Send, status: int, body: object) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": json.dumps(body).encode()})


# Clock ---------------------------------------------------------------------------


def move_clock(clock: ManualClock, body: object) -> str | None:
    """Apply a ``POST /__conformance/clock`` body and return why it was refused, if it was."""
    move: dict[str, Any] = body if isinstance(body, dict) else {}  # pyright: ignore[reportUnknownVariableType]
    to, by = _as_int(move.get("set")), _as_int(move.get("advance"))
    if to is not None and "advance" not in move:
        clock.set(datetime.fromtimestamp(to, UTC))
        return None
    if by is not None and by > 0 and "set" not in move:
        clock.advance(timedelta(seconds=by))
        return None
    return "the body is { set: <epoch seconds> } or { advance: <positive seconds> }"


# The ASGI bridge -----------------------------------------------------------------


async def run_asgi(app: AsgiApp, request: web.Request) -> web.StreamResponse:
    """Run ``app`` for one aiohttp request, as an ASGI server would."""
    raw_path, _, query = request.raw_path.partition("?")
    host = request.transport.get_extra_info("sockname") if request.transport else None
    peer = request.transport.get_extra_info("peername") if request.transport else None
    scope: AsgiScope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": f"{request.version.major}.{request.version.minor}",
        "method": request.method,
        "scheme": "http",
        "path": request.path,
        "raw_path": raw_path.encode("latin-1"),
        "query_string": query.encode("latin-1"),
        "root_path": "",
        "headers": [(name.lower(), value) for name, value in request.raw_headers],
        "server": None if host is None else (host[0], host[1]),
        "client": None if peer is None else (peer[0], peer[1]),
    }
    finished = False

    async def receive() -> Message:
        nonlocal finished
        if finished:
            # As a server does: the client stays connected until the
            # response is sent (Django watches for an early disconnect).
            await answered.wait()
            return {"type": "http.disconnect"}
        chunk = await request.content.readany()
        if not chunk:
            finished = True
            return {"type": "http.request", "body": b"", "more_body": False}
        return {"type": "http.request", "body": chunk, "more_body": True}

    status = 500
    headers: list[tuple[str, str]] = []
    body = bytearray()

    async def send(message: Message) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
            headers.extend(
                (name.decode("latin-1"), value.decode("latin-1"))
                for name, value in message.get("headers", [])
            )
        elif message["type"] == "http.response.body":
            body.extend(message.get("body", b""))

    answered = asyncio.Event()
    try:
        await app(scope, receive, send)
    finally:
        answered.set()
    response = web.Response(status=status, body=bytes(body))
    for name, value in headers:
        if name.lower() != "content-length":
            response.headers.add(name, value)
    return response


# The harness ---------------------------------------------------------------------


def _control_error(status: int, message: str) -> web.Response:
    return web.json_response(
        {"error": "invalid_request", "error_description": message}, status=status
    )


class ServerHarness:
    """The control API in front of the seeded server."""

    def __init__(self, framework: Framework = Framework.ASGI) -> None:
        self.framework = framework
        self.origin = ""
        self.current: Built | None = None
        self.app = web.Application(client_max_size=1024**3)
        self.app.router.add_route("*", "/{tail:.*}", self.handle)

    async def handle(self, request: web.Request) -> web.StreamResponse:
        """Serve a control request or forward to the seeded server."""
        path = request.path
        if path == "/__conformance/info":
            return web.json_response({"language": "python", "version": "0.1.0", "features": []})
        if path.startswith("/__conformance/"):
            return await self._control(request, path)
        if self.current is None:
            return web.json_response({"error": "not_seeded"}, status=503)
        if self.current.wsgi is not None:
            return await run_wsgi(self.current.wsgi, request)
        return await run_asgi(self.current.app, request)

    async def _control(self, request: web.Request, path: str) -> web.StreamResponse:  # noqa: PLR0911
        if request.method != "POST":
            return _control_error(405, "control requests are POST")
        try:
            body: Any = json.loads(await request.read())
        except ValueError:
            return _control_error(400, "the body must be JSON")
        if path == "/__conformance/reset":
            try:
                if not isinstance(body, dict):
                    raise UnsupportedSeedError("the seed must be an object")  # noqa: TRY301
                self.current = await build_from_seed(
                    cast("dict[str, Any]", body), self.origin, self.framework
                )
            except Exception as error:  # noqa: BLE001 - every bad seed answers 400
                self.current = None
                return _control_error(400, str(error) or type(error).__name__)
            return web.Response(status=204)
        if self.current is None:
            return _control_error(400, "reset first")
        if path == "/__conformance/login":
            self.current.login = body if isinstance(body, dict) else {"user": None}
            return web.Response(status=204)
        if path == "/__conformance/device":
            problem = await self.current.decide_device(_object(body))
            return _control_error(400, problem) if problem else web.Response(status=204)
        if path == "/__conformance/clock":
            problem = move_clock(self.current.clock, body)
            if problem is not None:
                return _control_error(400, problem)
            return web.json_response({"now": math.floor(self.current.clock.now().timestamp())})
        return _control_error(404, f"no control route {path}")


async def serve(port: int, *, exit_with_stdin: bool, framework: Framework = Framework.ASGI) -> None:
    """Serve the harness on ``127.0.0.1`` until a signal (or closed stdin) stops it."""
    harness = ServerHarness(framework)
    runner = web.AppRunner(harness.app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", port)
    await site.start()
    bound = runner.addresses[0][1]
    harness.origin = f"http://127.0.0.1:{bound}"
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    print(f"Listening on {harness.origin}", flush=True)

    if exit_with_stdin:

        def watch_stdin() -> None:
            # The raw descriptor, not sys.stdin: a thread blocked in a buffered
            # read holds its lock and aborts interpreter shutdown.
            while os.read(0, 65536):
                pass
            with contextlib.suppress(RuntimeError):  # the loop already closed
                loop.call_soon_threadsafe(stop.set)

        threading.Thread(target=watch_stdin, name="stdin-watch", daemon=True).start()
    try:
        await stop.wait()
    finally:
        await runner.cleanup()


def main() -> None:
    """Parse ``--port`` and ``--exit-with-stdin`` and serve."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--exit-with-stdin", action="store_true")
    parser.add_argument(
        "--framework", choices=[item.value for item in Framework], default=Framework.ASGI.value
    )
    arguments = parser.parse_args()
    asyncio.run(
        serve(
            arguments.port,
            exit_with_stdin=arguments.exit_with_stdin,
            framework=Framework(arguments.framework),
        )
    )


if __name__ == "__main__":
    main()

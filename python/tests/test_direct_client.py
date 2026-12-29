"""DirectClient, ported from typescript/src/client/direct-client.test.ts."""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta
from typing import Any

import pytest

from tests._fake_auth_server import (
    AUTHORIZE_URL,
    DEVICE_URL,
    END_SESSION_URL,
    INTROSPECT_URL,
    ISSUER,
    JWKS_URL,
    NOW,
    REDIRECT_URI,
    REVOKE_URL,
    TOKEN_URL,
    USERINFO_URL,
    FakeAuthServer,
    basic,
    form_of,
    json_response,
    query_of,
    signed_jwt,
    unsigned_jwt,
)
from udibo.oauth2 import (
    InvalidGrantError,
    InvalidRequestError,
    OAuth2Error,
    Secret,
    ServerError,
    TemporarilyUnavailableError,
)
from udibo.oauth2.client import (
    SIGNED_OUT,
    AuthenticatedEvent,
    AuthorizationServerEndpoints,
    DirectClient,
    DiscoveryCacheEntry,
    ErrorEvent,
    LoggedOutEvent,
    MemoryAuthRequestStorage,
    MemoryDiscoveryCache,
    MemoryRefreshTokenStorage,
    MemoryTokenStorage,
    OAuth2ClientEvent,
    PrivateNetworkRefusedError,
    TokenBundle,
    TokenRefreshedEvent,
)
from udibo.oauth2.http import Request, Response
from udibo.oauth2.testing import ManualClock
from udibo.oauth2.transport import HttpLimits, RequestRefusedError

ENDPOINTS = AuthorizationServerEndpoints(
    authorization=AUTHORIZE_URL,
    token=TOKEN_URL,
    revocation=REVOKE_URL,
    introspection=INTROSPECT_URL,
    device_authorization=DEVICE_URL,
    user_info=USERINFO_URL,
    jwks=JWKS_URL,
)

ID_TOKEN_REFUSED = "returned an id_token that did not verify"


def make_client(server: FakeAuthServer, **options: Any) -> DirectClient:
    options.setdefault("client_id", server.client_id)
    if server.client_secret is not None:
        options.setdefault("client_secret", server.client_secret)
    if "issuer" not in options:
        options.setdefault("endpoints", ENDPOINTS)
        endpoints = options["endpoints"]
        if endpoints is not None and (
            endpoints.jwks is not None
            or "id_token_keys" in options
            or endpoints.authorization is not None
            or endpoints.device_authorization is not None
        ):
            options.setdefault("expected_issuer", ISSUER)
    options.setdefault("redirect_uri", REDIRECT_URI)
    options.setdefault("auth_request_storage", MemoryAuthRequestStorage())
    options.setdefault("refresh_token_storage", MemoryRefreshTokenStorage())
    options.setdefault("clock", ManualClock(NOW))
    return DirectClient(transport=server, **options)


async def sign_in(client: DirectClient, server: FakeAuthServer, **login: Any) -> TokenBundle:
    redirect = await client.login(**login)
    result = await client.handle_authorization_callback(server.authorize(redirect.url))
    return result.tokens


def record(client: DirectClient) -> list[OAuth2ClientEvent]:
    events: list[OAuth2ClientEvent] = []
    client.subscribe(events.append)
    return events


# Authorization code and PKCE ---------------------------------------------------


async def test_full_round_trip_persists_the_bundle() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    redirect = await client.login(return_to="/dashboard", scope="read")
    query = query_of(redirect.url)
    assert query["response_type"] == "code"
    assert query["client_id"] == "app"
    assert query["code_challenge_method"] == "S256"
    assert query["state"] == redirect.state
    assert query["redirect_uri"] == REDIRECT_URI
    assert query["scope"] == "read"
    events = record(client)
    result = await client.handle_authorization_callback(server.authorize(redirect.url))
    assert result.return_to == "/dashboard"
    assert result.tokens.access_token.expose().startswith("access-")
    assert result.tokens.scope == "read"
    assert result.tokens.access_token_expires_at == NOW + timedelta(hours=1)
    assert isinstance(events[0], AuthenticatedEvent)
    stored = await client._token_storage.get()  # pyright: ignore[reportPrivateUsage]
    assert stored is result.tokens


async def test_callback_accepts_pairs_and_a_leading_question_mark() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    redirect = await client.login()
    query = server.authorize(redirect.url)
    pairs = [tuple(part.split("=", 1)) for part in query.split("&")]
    result = await client.handle_authorization_callback(pairs)  # type: ignore[arg-type]
    assert result.tokens.access_token.expose()
    second = await client.login()
    await client.handle_authorization_callback("?" + server.authorize(second.url))


async def test_callback_refuses_a_mapping_and_malformed_pairs() -> None:
    client = make_client(FakeAuthServer())
    with pytest.raises(TypeError, match="mapping"):
        await client.handle_authorization_callback({"code": "x"})  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="pairs"):
        await client.handle_authorization_callback([("code",)])  # type: ignore[list-item]


async def test_records_no_return_to_when_login_had_none() -> None:
    storage = MemoryAuthRequestStorage()
    client = make_client(FakeAuthServer(), auth_request_storage=storage)
    redirect = await client.login()
    stored = await storage.get(redirect.state)
    assert stored is not None
    assert stored.return_to is None


async def test_unsafe_return_to_collapses_to_root() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    redirect = await client.login(return_to="https://evil.example/")
    result = await client.handle_authorization_callback(server.authorize(redirect.url))
    assert result.return_to == "/"


async def test_explicit_redirect_uri_override_is_used_verbatim() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    redirect = await client.login(redirect_uri="https://other.example/cb")
    assert query_of(redirect.url)["redirect_uri"] == "https://other.example/cb"
    callback = server.authorize(redirect.url)
    query = dict(part.split("=", 1) for part in callback.split("&"))
    result = await client.exchange_authorization_code(
        query["code"], query["state"], redirect_uri="https://other.example/cb"
    )
    assert form_of(server.requests_to("/token")[-1])["redirect_uri"] == "https://other.example/cb"
    assert result.refresh_token is not None


async def test_origin_moves_the_authorize_url_and_redirect_uri() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    redirect = await client.login(origin="https://tenant.example.com")
    assert redirect.url.startswith("https://tenant.example.com/authorize?")
    assert query_of(redirect.url)["redirect_uri"] == "https://tenant.example.com/callback"
    with pytest.raises(ValueError, match="login origin"):
        await client.login(origin="ftp://tenant.example.com")


async def test_default_authorization_params_and_overrides() -> None:
    client = make_client(
        FakeAuthServer(), authorization_params={"audience": "api", "prompt": "login"}
    )
    query = query_of((await client.login()).url)
    assert query["audience"] == "api"
    assert query["prompt"] == "login"
    query = query_of((await client.login(extra_params={"audience": "other"})).url)
    assert query["audience"] == "other"
    query = query_of((await client.login(prompt="consent")).url)
    assert query["prompt"] == "consent"


@pytest.mark.parametrize(
    "name",
    [
        "state",
        "redirect_uri",
        "code_challenge",
        "code_challenge_method",
        "client_id",
        "response_type",
        "scope",
        "nonce",
        "request",
        "request_uri",
        "STATE",
    ],
)
async def test_refuses_client_owned_authorize_params(name: str) -> None:
    with pytest.raises(ValueError, match="may not set"):
        make_client(FakeAuthServer(), authorization_params={name: "x"})
    client = make_client(FakeAuthServer())
    with pytest.raises(ValueError, match="may not set"):
        await client.login(extra_params={name: "x"})


@pytest.mark.parametrize("name", ["state ", "redirect.uri", "a[b]", "", "é"])
async def test_refuses_malformed_authorize_param_names(name: str) -> None:
    with pytest.raises(ValueError, match="authorize-parameter name"):
        make_client(FakeAuthServer(), authorization_params={name: "x"})


async def test_drops_client_owned_names_from_the_endpoint_query() -> None:
    endpoints = AuthorizationServerEndpoints(
        authorization=f"{AUTHORIZE_URL}?state=evil&Redirect_Uri=x&keep=1&scope=admin",
        token=TOKEN_URL,
        jwks=JWKS_URL,
    )
    client = make_client(FakeAuthServer(), endpoints=endpoints)
    redirect = await client.login()
    query = query_of(redirect.url)
    assert query["state"] == redirect.state
    assert query["keep"] == "1"
    assert "Redirect_Uri" not in query
    assert "scope" not in query


async def test_sends_scope_zero_instead_of_the_default() -> None:
    client = make_client(FakeAuthServer(), scope="read")
    assert query_of((await client.login(scope="0")).url)["scope"] == "0"
    assert query_of((await client.login()).url)["scope"] == "read"


async def test_later_change_to_options_does_not_alter_defaults() -> None:
    params = {"audience": "api"}
    client = make_client(FakeAuthServer(), authorization_params=params)
    params["audience"] = "changed"
    assert query_of((await client.login()).url)["audience"] == "api"


async def test_duplicate_callbacks_share_one_exchange() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    callback = server.authorize((await client.login()).url)
    first, second = await asyncio.gather(
        client.handle_authorization_callback(callback),
        client.handle_authorization_callback(callback),
    )
    assert first.tokens is second.tokens
    assert len(server.requests_to("/token")) == 1


async def test_cancelled_callback_waiter_does_not_cancel_the_exchange() -> None:
    server = FakeAuthServer()
    gate = asyncio.Event()

    async def slow_token(request: Request) -> Response:
        await gate.wait()
        server.overrides.pop("/token")
        return server._token(request)  # pyright: ignore[reportPrivateUsage]

    client = make_client(server)
    callback = server.authorize((await client.login()).url)
    server.override("/token", slow_token)
    waiter = asyncio.ensure_future(client.handle_authorization_callback(callback))
    await asyncio.sleep(0)
    waiter.cancel()
    other = asyncio.ensure_future(client.handle_authorization_callback(callback))
    await asyncio.sleep(0)
    gate.set()
    result = await other
    assert result.tokens.access_token.expose()
    assert waiter.cancelled()


async def test_callback_error_surfaces_the_server_error() -> None:
    client = make_client(FakeAuthServer())
    events = record(client)
    with pytest.raises(OAuth2Error, match="nope") as caught:
        await client.handle_authorization_callback(
            "error=access_denied&error_description=nope&error_uri=https://x.example/e"
        )
    assert caught.value.code == "access_denied"
    assert caught.value.error_uri == "https://x.example/e"
    assert caught.value.is_upstream
    assert isinstance(events[0], ErrorEvent)


async def test_callback_with_an_unknown_error_code_keeps_it() -> None:
    client = make_client(FakeAuthServer())
    with pytest.raises(OAuth2Error) as caught:
        await client.handle_authorization_callback("error=weird_thing")
    assert caught.value.code == "weird_thing"
    assert "authorization error" in str(caught.value)


async def test_callback_missing_code_or_state() -> None:
    client = make_client(FakeAuthServer())
    with pytest.raises(TypeError, match="`code`"):
        await client.handle_authorization_callback("state=x")
    with pytest.raises(TypeError, match="`state`"):
        await client.handle_authorization_callback("code=x")


# Auth request records ---------------------------------------------------------


async def test_unknown_state_is_invalid_grant() -> None:
    client = make_client(FakeAuthServer())
    with pytest.raises(InvalidGrantError, match="unknown state") as caught:
        await client.handle_authorization_callback("code=c&state=nope")
    assert caught.value.is_upstream


async def test_stale_auth_request_is_refused_and_consumed() -> None:
    server = FakeAuthServer()
    clock = ManualClock(NOW)
    storage = MemoryAuthRequestStorage(clock=clock, ttl=None)
    client = make_client(server, clock=clock, auth_request_storage=storage)
    redirect = await client.login()
    clock.advance(timedelta(minutes=10, seconds=1))
    with pytest.raises(InvalidGrantError, match="expired"):
        await client.handle_authorization_callback(server.authorize(redirect.url))
    assert await storage.get(redirect.state) is None
    assert server.requests_to("/token") == []


async def test_configured_ttl_keeps_a_pending_login_longer() -> None:
    server = FakeAuthServer()
    clock = ManualClock(NOW)
    storage = MemoryAuthRequestStorage(clock=clock, ttl=None)
    client = make_client(
        server, clock=clock, auth_request_storage=storage, auth_request_ttl=timedelta(hours=1)
    )
    redirect = await client.login()
    clock.advance(timedelta(minutes=30))
    await client.handle_authorization_callback(server.authorize(redirect.url))
    unlimited = make_client(server, clock=clock, auth_request_ttl=None)
    redirect = await unlimited.login()
    clock.advance(timedelta(days=30))
    await unlimited.handle_authorization_callback(server.authorize(redirect.url))


async def test_refuses_a_non_positive_ttl() -> None:
    with pytest.raises(ValueError, match="auth_request_ttl"):
        make_client(FakeAuthServer(), auth_request_ttl=timedelta(0))


async def test_refuses_a_storage_without_take() -> None:
    class NoTake:
        async def get(self, state: str) -> None:
            return None

    with pytest.raises(TypeError, match="take"):
        make_client(FakeAuthServer(), auth_request_storage=NoTake())
    client = make_client(FakeAuthServer())
    with pytest.raises(TypeError, match="take"):
        await client.login(auth_request_storage=NoTake())  # type: ignore[arg-type]


async def test_racing_callbacks_on_one_state_redeem_once() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    redirect = await client.login()
    first = server.authorize(redirect.url)
    query = dict(part.split("=", 1) for part in first.split("&"))
    results = await asyncio.gather(
        client.exchange_authorization_code(query["code"], redirect.state),
        client.exchange_authorization_code("other-code", redirect.state),
        return_exceptions=True,
    )
    assert sum(isinstance(r, InvalidGrantError) for r in results) == 1
    assert len(server.requests_to("/token")) == 1


async def test_token_failure_still_consumes_the_auth_request() -> None:
    server = FakeAuthServer()
    storage = MemoryAuthRequestStorage()
    client = make_client(server, auth_request_storage=storage)
    redirect = await client.login()
    server.override("/token", json_response(503, {"error": "temporarily_unavailable"}))
    with pytest.raises(TemporarilyUnavailableError):
        await client.handle_authorization_callback(f"code=x&state={redirect.state}")
    assert await storage.get(redirect.state) is None


async def test_exchange_result_carries_the_record() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    redirect = await client.login(return_to="https://evil.example/")
    query = dict(p.split("=", 1) for p in server.authorize(redirect.url).split("&"))
    result = await client.exchange_authorization_code(query["code"], query["state"])
    assert result.return_to == "https://evil.example/"
    assert result.scope_forwarded is True
    assert result.raw["token_type"] == "Bearer"
    assert await client._token_storage.get() is None  # pyright: ignore[reportPrivateUsage]


# Storage outside a browser ----------------------------------------------------


async def test_refuses_sign_in_without_auth_request_storage() -> None:
    server = FakeAuthServer()
    client = DirectClient(
        client_id="app", endpoints=ENDPOINTS, expected_issuer=ISSUER, transport=server
    )
    with pytest.raises(TypeError, match="auth_request_storage"):
        await client.login()
    with pytest.raises(TypeError, match="auth_request_storage"):
        await client.exchange_authorization_code("c", "s")
    with pytest.raises(TypeError, match="auth_request_storage"):
        await client.handle_authorization_callback("code=c&state=s")
    assert server.requests == []


async def test_signs_in_with_per_call_storage() -> None:
    server = FakeAuthServer()
    storage = MemoryAuthRequestStorage()
    client = DirectClient(
        client_id="app",
        endpoints=ENDPOINTS,
        expected_issuer=ISSUER,
        redirect_uri=REDIRECT_URI,
        transport=server,
        clock=ManualClock(NOW),
    )
    redirect = await client.login(auth_request_storage=storage)
    query = dict(p.split("=", 1) for p in server.authorize(redirect.url).split("&"))
    result = await client.exchange_authorization_code(
        query["code"], query["state"], auth_request_storage=storage
    )
    assert result.tokens.access_token.expose()


async def test_refuses_callback_without_refresh_token_storage_leaving_the_request() -> None:
    server = FakeAuthServer()
    storage = MemoryAuthRequestStorage()
    client = DirectClient(
        client_id="app",
        endpoints=ENDPOINTS,
        expected_issuer=ISSUER,
        redirect_uri=REDIRECT_URI,
        auth_request_storage=storage,
        transport=server,
    )
    redirect = await client.login()
    with pytest.raises(TypeError, match="refresh_token_storage"):
        await client.handle_authorization_callback(server.authorize(redirect.url))
    assert await storage.get(redirect.state) is not None


async def test_refuses_device_flow_without_refresh_token_storage() -> None:
    server = FakeAuthServer()
    client = DirectClient(
        client_id="app", endpoints=ENDPOINTS, expected_issuer=ISSUER, transport=server
    )
    with pytest.raises(TypeError, match="refresh_token_storage"):
        await client.start_device_authorization()
    with pytest.raises(TypeError, match="refresh_token_storage"):
        await client.poll_device_token("d")
    assert server.requests == []


async def test_client_credentials_needs_neither_storage() -> None:
    server = FakeAuthServer(client_secret="s3cret")
    client = DirectClient(
        client_id="app",
        client_secret="s3cret",
        endpoints=AuthorizationServerEndpoints(token=TOKEN_URL),
        transport=server,
    )
    tokens = await client.get_client_credentials_token(scope="read")
    assert tokens.scope == "read"
    assert form_of(server.requests_to("/token")[0])["scope"] == "read"


# Refresh ----------------------------------------------------------------------


async def test_concurrent_refreshes_share_one_and_rotate() -> None:
    server = FakeAuthServer()
    refresh = MemoryRefreshTokenStorage()
    client = make_client(server, refresh_token_storage=refresh)
    await sign_in(client, server)
    before = await refresh.get()
    events = record(client)
    first, second = await asyncio.gather(client.refresh(), client.refresh())
    assert first is second
    assert len(server.requests_to("/token")) == 2
    after = await refresh.get()
    assert after is not None
    assert before is not None
    assert not after.equals(before)
    assert [type(e) for e in events] == [TokenRefreshedEvent]


async def test_refresh_without_a_refresh_token_is_invalid_grant() -> None:
    client = make_client(FakeAuthServer())
    with pytest.raises(InvalidGrantError, match="no refresh token") as caught:
        await client.refresh()
    assert caught.value.is_upstream


async def test_invalid_grant_clears_the_session_and_logs_out() -> None:
    server = FakeAuthServer()
    refresh = MemoryRefreshTokenStorage()
    client = make_client(server, refresh_token_storage=refresh)
    await sign_in(client, server)
    server._refresh_tokens.clear()  # pyright: ignore[reportPrivateUsage]
    events = record(client)
    with pytest.raises(InvalidGrantError):
        await client.refresh()
    assert await refresh.get() is None
    assert await client._token_storage.get() is None  # pyright: ignore[reportPrivateUsage]
    assert events == [LoggedOutEvent("invalid_grant")]


async def test_keeps_a_token_another_tab_rotated_in_and_refreshes_with_it() -> None:
    server = FakeAuthServer()
    refresh = MemoryRefreshTokenStorage()
    client = make_client(server, refresh_token_storage=refresh)
    await sign_in(client, server)
    newer = server.mint_refresh_token()
    stale = await refresh.get()
    assert stale is not None
    server._refresh_tokens.discard(stale.expose())  # pyright: ignore[reportPrivateUsage]

    original = server._token  # pyright: ignore[reportPrivateUsage]

    async def swap_then_answer(request: Request) -> Response:
        await refresh.set(Secret(newer))
        server.overrides.pop("/token")
        return original(request)

    server.override("/token", swap_then_answer)
    access = await client.refresh()
    assert access.expose().startswith("access-")
    presented = [form_of(r)["refresh_token"] for r in server.requests_to("/token")[1:]]
    assert presented == [stale.expose(), newer]


async def test_clears_the_session_when_the_newer_token_is_dead_too() -> None:
    server = FakeAuthServer()
    refresh = MemoryRefreshTokenStorage()
    client = make_client(server, refresh_token_storage=refresh)
    await sign_in(client, server)
    server._refresh_tokens.clear()  # pyright: ignore[reportPrivateUsage]
    count = 0

    async def swap(request: Request) -> Response:
        nonlocal count
        count += 1
        await refresh.set(Secret(f"dead-{count}"))
        return json_response(400, {"error": "invalid_grant"})

    server.override("/token", swap)
    events = record(client)
    with pytest.raises(InvalidGrantError):
        await client.refresh()
    # The retry with the second token failed too; the third token stays, unredeemed.
    assert count == 2
    assert events == []
    stored = await refresh.get()
    assert stored is not None
    assert stored.expose() == "dead-2"


async def test_clears_on_invalid_grant_when_the_store_cannot_be_reread() -> None:
    server = FakeAuthServer()

    class Flaky(MemoryRefreshTokenStorage):
        fail = False

        async def get(self) -> Secret | None:
            if self.fail:
                raise OSError("store down")
            return await super().get()

    refresh = Flaky()
    client = make_client(server, refresh_token_storage=refresh)
    await sign_in(client, server)

    async def dead(request: Request) -> Response:
        refresh.fail = True
        return json_response(400, {"error": "invalid_grant"})

    server.override("/token", dead)
    events = record(client)
    with pytest.raises(InvalidGrantError):
        await client.refresh()
    assert events == [LoggedOutEvent("invalid_grant")]
    assert await client._token_storage.get() is None  # pyright: ignore[reportPrivateUsage]


async def test_sign_in_during_a_dead_refresh_stays_intact() -> None:
    server = FakeAuthServer()
    refresh = MemoryRefreshTokenStorage()
    client = make_client(server, refresh_token_storage=refresh)
    await sign_in(client, server)
    gate = asyncio.Event()

    entered = asyncio.Event()
    original = server._token  # pyright: ignore[reportPrivateUsage]

    async def dead(request: Request) -> Response:
        if form_of(request)["grant_type"] != "refresh_token":
            return original(request)
        entered.set()
        await gate.wait()
        return json_response(400, {"error": "invalid_grant"})

    server.override("/token", dead)
    refreshing = asyncio.ensure_future(client.refresh())
    await entered.wait()
    new_tokens = await sign_in(client, server)
    gate.set()
    with pytest.raises(InvalidGrantError, match="session changed"):
        await refreshing
    assert await client._token_storage.get() is new_tokens  # pyright: ignore[reportPrivateUsage]
    assert await refresh.get() is not None


async def test_refuses_refresh_when_the_store_cannot_be_read() -> None:
    class Broken(MemoryRefreshTokenStorage):
        async def get(self) -> Secret | None:
            raise OSError("store down")

    client = make_client(FakeAuthServer(), refresh_token_storage=Broken())
    events = record(client)
    with pytest.raises(OSError, match="store down"):
        await client.refresh()
    assert len(events) == 1
    assert isinstance(events[0], ErrorEvent)
    events.clear()
    state = await client.renew_session()
    assert state == SIGNED_OUT
    assert events == []


async def test_transient_refresh_failure_emits_error_but_keeps_the_session() -> None:
    server = FakeAuthServer()
    refresh = MemoryRefreshTokenStorage()
    client = make_client(server, refresh_token_storage=refresh)
    await sign_in(client, server)
    server.override("/token", json_response(503, {"error": "temporarily_unavailable"}))
    events = record(client)
    with pytest.raises(TemporarilyUnavailableError):
        await client.refresh()
    assert len(events) == 1
    assert isinstance(events[0], ErrorEvent)
    assert await refresh.get() is not None


async def test_refresh_survives_a_cancelled_caller() -> None:
    server = FakeAuthServer()
    refresh = MemoryRefreshTokenStorage()
    client = make_client(server, refresh_token_storage=refresh)
    await sign_in(client, server)
    gate = asyncio.Event()
    original = server._token  # pyright: ignore[reportPrivateUsage]

    async def slow(request: Request) -> Response:
        await gate.wait()
        return original(request)

    server.override("/token", slow)
    waiter = asyncio.ensure_future(client.refresh())
    await asyncio.sleep(0)
    waiter.cancel()
    await asyncio.sleep(0)
    gate.set()
    for _ in range(10):
        await asyncio.sleep(0)
    stored = await refresh.get()
    assert stored is not None
    assert stored.expose() in server._refresh_tokens  # pyright: ignore[reportPrivateUsage]


async def test_exchange_refresh_token_stores_nothing() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    token = server.mint_refresh_token()
    result = await client.exchange_refresh_token(token)
    assert result.refresh_token is not None
    assert await client._token_storage.get() is None  # pyright: ignore[reportPrivateUsage]


# Client credentials and client authentication ---------------------------------


async def test_client_credentials_requires_a_secret() -> None:
    client = make_client(FakeAuthServer())
    with pytest.raises(RuntimeError, match="confidential"):
        await client.get_client_credentials_token()


async def test_confidential_client_uses_basic_only() -> None:
    server = FakeAuthServer(client_secret="s3cret")
    client = make_client(server, scope="read")
    events = record(client)
    await client.get_client_credentials_token()
    request = server.requests_to("/token")[0]
    assert request.header("authorization") == basic("app", "s3cret")
    form = form_of(request)
    assert "client_id" not in form
    assert "client_secret" not in form
    assert form["scope"] == "read"
    assert isinstance(events[0], AuthenticatedEvent)


async def test_basic_auth_form_encodes_the_credentials() -> None:
    server = FakeAuthServer(client_id="a b", client_secret="p:ss&")
    client = make_client(server)
    await client.get_client_credentials_token()
    assert server.requests_to("/token")[0].header("authorization") == basic("a+b", "p%3Ass%26")


async def test_public_client_sends_only_a_body_client_id() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    await sign_in(client, server)
    request = server.requests_to("/token")[0]
    assert request.header("authorization") is None
    assert form_of(request)["client_id"] == "app"
    assert request.header("content-type") == "application/x-www-form-urlencoded"
    assert request.header("accept") == "application/json"


def test_token_endpoint_auth_method_checks() -> None:
    with pytest.raises(ValueError, match="needs a `client_secret`"):
        make_client(FakeAuthServer(), token_endpoint_auth_method="client_secret_post")
    with pytest.raises(ValueError, match="must be"):
        make_client(
            FakeAuthServer(client_secret="x"),
            token_endpoint_auth_method="private_key_jwt",
        )


def test_construction_guards() -> None:
    server = FakeAuthServer()
    assert not make_client(server).is_confidential
    assert make_client(server, client_secret=Secret("x")).is_confidential
    with pytest.raises(ValueError, match="empty string"):
        make_client(server, client_secret="")
    with pytest.raises(TypeError, match="not both"):
        make_client(server, issuer=ISSUER, endpoints=ENDPOINTS)
    with pytest.raises(ValueError, match="timeout must be positive"):
        make_client(server, timeout=timedelta(0))
    with pytest.raises(TypeError, match="timedelta"):
        make_client(server, timeout=5)
    client = make_client(server)
    assert client.client_id == "app"
    assert client.redirect_uri == REDIRECT_URI
    assert client.authorization_endpoint == AUTHORIZE_URL
    assert client.end_session_endpoint is None
    assert client.metadata is None
    assert not client.uses_dpop


# Introspection, revocation, device ---------------------------------------------


async def test_introspects_and_revokes() -> None:
    server = FakeAuthServer(client_secret="s3cret")
    client = make_client(server)
    tokens = await client.get_client_credentials_token()
    result = await client.introspect(tokens.access_token, token_type_hint="access_token")
    assert result["active"] is True
    request = server.requests_to("/introspect")[0]
    assert form_of(request)["token_type_hint"] == "access_token"
    assert request.header("authorization") == basic("app", "s3cret")
    await client.revoke(tokens.access_token, token_type_hint="access_token")
    revoke = server.requests_to("/revoke")[0]
    assert form_of(revoke) == {
        "token": tokens.access_token.expose(),
        "token_type_hint": "access_token",
    }


async def test_introspection_requires_a_secret() -> None:
    with pytest.raises(RuntimeError, match="RFC 7662"):
        await make_client(FakeAuthServer()).introspect("t")


async def test_revocation_error_is_raised() -> None:
    server = FakeAuthServer()
    server.override("/revoke", json_response(400, {"error": "unsupported_token_type"}))
    with pytest.raises(OAuth2Error) as caught:
        await make_client(server).revoke("t")
    assert caught.value.code == "unsupported_token_type"
    assert caught.value.status == 400


async def test_revocation_refuses_a_redirect() -> None:
    server = FakeAuthServer()
    server.override("/revoke", Response(status=307, headers=(("location", "https://x.example"),)))
    with pytest.raises(ServerError, match="redirect"):
        await make_client(server).revoke("t")


async def test_missing_endpoint_is_a_configuration_error() -> None:
    client = make_client(FakeAuthServer(), endpoints=AuthorizationServerEndpoints(token=TOKEN_URL))
    with pytest.raises(RuntimeError, match="revocation endpoint is not configured"):
        await client.revoke("t")


async def test_starts_a_device_authorization() -> None:
    server = FakeAuthServer()
    client = make_client(server, scope="read")
    grant = await client.start_device_authorization()
    assert grant["device_code"] == "device-1"
    assert form_of(server.requests_to("/device_authorization")[0]) == {
        "client_id": "app",
        "scope": "read",
    }


async def test_device_endpoint_authenticates_a_confidential_client() -> None:
    server = FakeAuthServer(client_secret="s3cret")
    await make_client(server).start_device_authorization(scope="x")
    request = server.requests_to("/device_authorization")[0]
    assert request.header("authorization") == basic("app", "s3cret")
    assert "client_id" not in form_of(request)


async def test_refuses_a_device_response_without_device_code() -> None:
    server = FakeAuthServer()
    server.override("/device_authorization", json_response(200, {"user_code": "x"}))
    with pytest.raises(ServerError, match='no "device_code"'):
        await make_client(server).start_device_authorization()


async def test_polls_through_pending_and_slow_down() -> None:
    server = FakeAuthServer(pending_polls=2, slow_down_polls=1)
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    client = make_client(server)
    events = record(client)
    tokens = await client.poll_device_token("device-1", interval=timedelta(seconds=5), sleep=sleep)
    assert tokens.access_token.expose()
    assert waits == [10, 10, 10]
    assert isinstance(events[0], AuthenticatedEvent)
    form = form_of(server.requests_to("/token")[0])
    assert form == {
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "device_code": "device-1",
        "client_id": "app",
    }


async def test_poll_interval_floor_is_one_second() -> None:
    server = FakeAuthServer(pending_polls=1)
    waits: list[float] = []

    async def sleep(seconds: float) -> None:
        waits.append(seconds)

    await make_client(server).poll_device_token("d", interval=timedelta(seconds=0), sleep=sleep)
    assert waits == [1]


async def test_polling_gives_up_after_thirty_minutes() -> None:
    server = FakeAuthServer(pending_polls=10_000)
    clock = ManualClock(NOW)

    async def sleep(seconds: float) -> None:
        clock.advance(timedelta(seconds=seconds))

    client = make_client(server, clock=clock)
    with pytest.raises(InvalidGrantError, match="expired before authorization"):
        await client.poll_device_token("d", sleep=sleep)
    assert clock.now() == NOW + timedelta(minutes=30)


async def test_polling_stops_at_expires_at_and_on_other_errors() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    with pytest.raises(InvalidGrantError, match="expired"):
        await client.poll_device_token("d", expires_at=NOW)
    server.override("/token", json_response(400, {"error": "access_denied"}))
    with pytest.raises(OAuth2Error) as caught:
        await client.poll_device_token("d")
    assert caught.value.code == "access_denied"


async def test_cancelling_the_poll_stops_it() -> None:
    server = FakeAuthServer(pending_polls=10_000)
    client = make_client(server)
    task = asyncio.ensure_future(client.poll_device_token("d"))
    await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(server.requests_to("/token")) == 1


# Resource requests -------------------------------------------------------------


def api_request(**kwargs: Any) -> Request:
    kwargs.setdefault("method", "GET")
    kwargs.setdefault("url", "https://api.example.com/notes")
    return Request(**kwargs)


async def test_fetch_attaches_bearer_and_refreshes_on_invalid_token() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    tokens = await sign_in(client, server)
    seen: list[str | None] = []

    def api(request: Request) -> Response:
        seen.append(request.header("authorization"))
        if len(seen) == 1:
            return Response(
                status=401, headers=(("www-authenticate", 'Bearer error="invalid_token"'),)
            )
        return Response(status=200, body=b"ok")

    server.override("/notes", api)
    response = await client.fetch(
        api_request(method="POST", body=b"payload", headers=(("x-trace", "1"),))
    )
    assert response.status == 200
    assert seen[0] == f"Bearer {tokens.access_token.expose()}"
    assert seen[1] != seen[0]
    replays = server.requests_to("/notes")
    assert all(r.body == b"payload" and r.header("x-trace") == "1" for r in replays)


async def test_fetch_leaves_other_401s_and_a_set_authorization_alone() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    await sign_in(client, server)
    server.override("/notes", Response(status=401, headers=(("www-authenticate", "Bearer"),)))
    assert (await client.fetch(api_request())).status == 401
    assert len(server.requests_to("/token")) == 1
    await client.fetch(api_request(headers=(("authorization", "Basic abc"),)))
    assert server.requests_to("/notes")[-1].header("authorization") == "Basic abc"


async def test_fetch_without_tokens_sends_unchanged() -> None:
    server = FakeAuthServer()
    server.override("/notes", Response(status=200))
    await make_client(server).fetch(api_request())
    assert server.requests_to("/notes")[0].header("authorization") is None


async def test_fetch_reports_the_original_401_when_no_token_can_be_minted() -> None:
    server = FakeAuthServer(issue_refresh_tokens=False)
    client = make_client(server)
    await sign_in(client, server)
    server.override(
        "/notes",
        Response(status=401, headers=(("www-authenticate", 'Bearer error="invalid_token"'),)),
    )
    response = await client.fetch(api_request())
    assert response.status == 401
    assert len(server.requests_to("/notes")) == 1


async def test_fetch_raises_when_the_retry_itself_fails() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    await sign_in(client, server)
    calls = 0

    def api(request: Request) -> Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return Response(
                status=401, headers=(("www-authenticate", 'Bearer error="invalid_token"'),)
            )
        raise OSError("connection reset")

    server.override("/notes", api)
    with pytest.raises(TemporarilyUnavailableError, match="resource server"):
        await client.fetch(api_request())


async def test_fetch_passes_limits_to_the_transport() -> None:
    seen: list[HttpLimits] = []

    class Recording(FakeAuthServer):
        async def send(self, request: Request, limits: HttpLimits, /) -> Response:
            seen.append(limits)
            return Response(status=200)

    server = Recording()
    client = make_client(server, timeout=timedelta(seconds=3))
    await client.fetch(api_request())
    await client.fetch(
        api_request(), limits=HttpLimits(timeout=timedelta(seconds=1), max_response_bytes=10)
    )
    assert seen[0].timeout == timedelta(seconds=3)
    assert seen[1] == HttpLimits(timeout=timedelta(seconds=1), max_response_bytes=10)


# Session state -------------------------------------------------------------------


async def test_session_state() -> None:
    server = FakeAuthServer(id_token_claims={"sub": "user-1", "name": "Ada"})
    clock = ManualClock(NOW)
    refresh = MemoryRefreshTokenStorage()
    client = make_client(server, clock=clock, refresh_token_storage=refresh)
    assert await client.get_session() == SIGNED_OUT
    await sign_in(client, server)
    state = await client.get_session()
    assert state.is_authenticated
    assert state.session_expires_in == 3600
    assert state.user is not None
    assert state.user["name"] == "Ada"
    clock.advance(timedelta(hours=2))
    assert (await client.get_session()).session_expires_in == 0
    await refresh.clear()
    assert await client.get_session() == SIGNED_OUT


async def test_session_from_a_bare_token() -> None:
    server = FakeAuthServer()
    storage = MemoryTokenStorage()
    await storage.set(TokenBundle(access_token=Secret("t")))
    client = make_client(
        server, token_storage=storage, endpoints=AuthorizationServerEndpoints(token=TOKEN_URL)
    )
    state = await client.get_session()
    assert state.is_authenticated
    assert state.user is None
    assert state.session_expires_in is None


async def test_session_after_reload_with_only_a_refresh_token() -> None:
    server = FakeAuthServer()
    refresh = MemoryRefreshTokenStorage()
    await refresh.set(Secret(server.mint_refresh_token()))
    client = make_client(server, refresh_token_storage=refresh)
    events = record(client)
    state = await client.get_session()
    assert state.is_authenticated
    assert state.session_expires_in == 0
    assert state.user is None
    renewed = await client.renew_session()
    assert renewed.session_expires_in == 3600
    assert [type(e) for e in events] == [TokenRefreshedEvent, AuthenticatedEvent]


async def test_session_with_an_empty_access_token_is_signed_out() -> None:
    storage = MemoryTokenStorage()
    await storage.set(TokenBundle(access_token=Secret("")))
    assert await make_client(FakeAuthServer(), token_storage=storage).get_session() == SIGNED_OUT


async def test_broken_id_token_reads_as_signed_out_and_emits() -> None:
    storage = MemoryTokenStorage()
    await storage.set(TokenBundle(access_token=Secret("t"), id_token=Secret("not-a-jwt")))
    client = make_client(FakeAuthServer(), token_storage=storage)
    events = record(client)
    assert await client.get_session() == SIGNED_OUT
    assert isinstance(events[0], ErrorEvent)


async def test_background_renew_stays_quiet() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    await sign_in(client, server)
    server.override("/token", json_response(503, {}))
    server.override("/userinfo", json_response(503, {}))
    events = record(client)
    clock = client._clock  # pyright: ignore[reportPrivateUsage]
    assert isinstance(clock, ManualClock)
    clock.advance(timedelta(hours=2))
    state = await client.renew_session()
    assert state == SIGNED_OUT
    assert events == []


async def test_renew_reports_signed_out_when_the_refresh_token_is_dead() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    await sign_in(client, server)
    server._refresh_tokens.clear()  # pyright: ignore[reportPrivateUsage]
    events = record(client)
    assert await client.renew_session() == SIGNED_OUT
    assert events == [LoggedOutEvent("invalid_grant")]


async def test_renew_is_a_no_op_for_client_credentials() -> None:
    server = FakeAuthServer(client_secret="s", issue_refresh_tokens=False)
    client = make_client(server, endpoints=AuthorizationServerEndpoints(token=TOKEN_URL))
    await client.get_client_credentials_token()
    state = await client.renew_session()
    assert state.is_authenticated
    assert state.user is None


async def test_get_access_token_refreshes_near_expiry() -> None:
    server = FakeAuthServer()
    clock = ManualClock(NOW)
    client = make_client(server, clock=clock)
    tokens = await sign_in(client, server)
    assert await client.get_access_token() is tokens.access_token
    clock.advance(timedelta(minutes=59, seconds=31))
    fresh = await client.get_access_token()
    assert not fresh.equals(tokens.access_token)


async def test_authorization_headers() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    tokens = await sign_in(client, server)
    headers = await client.get_authorization_headers("https://api.example.com/x", method="post")
    assert headers == {"authorization": f"Bearer {tokens.access_token.expose()}"}


# ID token, UserInfo and get_user ---------------------------------------------------


def test_decode_id_token() -> None:
    client = make_client(FakeAuthServer())
    token = unsigned_jwt({"sub": "u", "name": "Zoë"})
    assert client.decode_id_token(token) == {"sub": "u", "name": "Zoë"}
    header, payload, _ = token.split(".")
    assert client.decode_id_token(f"{header}.{payload.rstrip('=')}.x")["name"] == "Zoë"
    with pytest.raises(ValueError, match="malformed"):
        client.decode_id_token("onlyone")
    with pytest.raises(ValueError, match="malformed"):
        client.decode_id_token("a.W10.c")


async def test_get_user_prefers_the_id_token() -> None:
    server = FakeAuthServer(id_token_claims={"sub": "user-1", "email": "a@example.com"})
    client = make_client(server)
    await sign_in(client, server)
    user = await client.get_user()
    assert user is not None
    assert user["email"] == "a@example.com"
    assert server.requests_to("/userinfo") == []


async def test_get_user_signed_out_and_without_userinfo() -> None:
    assert await make_client(FakeAuthServer()).get_user() is None
    storage = MemoryTokenStorage()
    await storage.set(TokenBundle(access_token=Secret("t")))
    client = make_client(
        FakeAuthServer(), token_storage=storage, endpoints=AuthorizationServerEndpoints()
    )
    assert await client.get_user() is None


async def test_userinfo_sub_must_match_the_id_token() -> None:
    server = FakeAuthServer(id_token_claims={"sub": "someone-else"})
    client = make_client(server)
    await sign_in(client, server)
    with pytest.raises(ServerError, match="sub does not match"):
        await client.get_user_info()


async def test_refuses_an_html_userinfo_response() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    await sign_in(client, server)
    server.override(
        "/userinfo",
        Response(status=200, headers=(("content-type", "text/html"),), body=b"<html>"),
    )
    with pytest.raises(ServerError, match='"text/html" response that was not valid JSON'):
        await client.get_user_info()


@pytest.mark.parametrize(
    ("claims", "problem"),
    [
        ({"iss": "https://evil.example"}, 'id_token "iss" is'),
        ({"aud": "other"}, 'id_token "aud"'),
        ({"aud": ["other", "app"]}, 'id_token "azp"'),
        ({"aud": ["other", "app"], "azp": "app"}, None),
        ({"exp": int(NOW.timestamp()) - 120}, "expired"),
        ({"exp": int(NOW.timestamp()) - 119}, None),
        ({"exp": None}, "expired"),
        ({"iat": None}, '"iat" (null)'),
        ({"iat": int(NOW.timestamp()) + 121}, '"iat"'),
        ({"nbf": int(NOW.timestamp()) + 121}, '"nbf"'),
    ],
)
async def test_checks_id_token_claims(claims: dict[str, Any], problem: str | None) -> None:
    server = FakeAuthServer(id_token_claims={"sub": "u", **claims})
    client = make_client(server, issuer=ISSUER)
    if problem is None:
        await sign_in(client, server)
        return
    with pytest.raises(ServerError, match=ID_TOKEN_REFUSED) as caught:
        await sign_in(client, server)
    assert problem in str(caught.value.__cause__)


@pytest.mark.parametrize(
    ("claims", "problem"),
    [
        ({"aud": "other"}, '"aud"'),
        ({"iss": "https://evil.example"}, '"iss"'),
        ({"sub": "someone-else"}, 'keep the original "iss" and "sub"'),
    ],
)
async def test_refresh_refuses_a_bad_id_token_and_keeps_the_old_tokens(
    claims: dict[str, Any], problem: str
) -> None:
    server = FakeAuthServer(id_token_claims={"sub": "u"})
    tokens = MemoryTokenStorage()
    client = make_client(server, issuer=ISSUER, token_storage=tokens)
    before = await sign_in(client, server)
    server.id_token_claims = {"sub": "u", **claims}
    with pytest.raises(ServerError, match=ID_TOKEN_REFUSED) as caught:
        await client.refresh()
    assert problem in str(caught.value.__cause__)
    stored = await tokens.get()
    assert stored is not None
    assert stored.access_token.expose() == before.access_token.expose()


async def test_refresh_at_an_origin_still_checks_the_id_token_issuer() -> None:
    server = FakeAuthServer(id_token_claims={"sub": "u", "iss": "https://evil.example"})
    client = make_client(server, issuer=ISSUER)
    with pytest.raises(ServerError, match=ID_TOKEN_REFUSED) as caught:
        await client.exchange_refresh_token(
            server.mint_refresh_token(), origin="https://tenant.example.com"
        )
    assert '"iss"' in str(caught.value.__cause__)


async def test_id_token_must_be_a_jwt() -> None:
    server = FakeAuthServer()
    server.override(
        "/token",
        json_response(200, {"access_token": "a", "token_type": "Bearer", "id_token": None}),
    )
    client = make_client(server)
    with pytest.raises(ServerError, match=ID_TOKEN_REFUSED) as caught:
        await client.exchange_refresh_token("r")
    assert "not a string" in str(caught.value.__cause__)


async def test_id_token_missing_exp_has_expired() -> None:
    server = FakeAuthServer()
    token = signed_jwt({"iss": ISSUER, "aud": "app", "iat": int(NOW.timestamp())})
    server.override(
        "/token",
        json_response(200, {"access_token": "a", "token_type": "Bearer", "id_token": token}),
    )
    client = make_client(server, issuer=ISSUER)
    with pytest.raises(ServerError, match=ID_TOKEN_REFUSED) as caught:
        await client.exchange_refresh_token("r")
    assert "expired" in str(caught.value.__cause__)


# Logout --------------------------------------------------------------------------


async def test_logout_revokes_clears_and_emits() -> None:
    server = FakeAuthServer()
    refresh = MemoryRefreshTokenStorage()
    client = make_client(server, refresh_token_storage=refresh)
    await sign_in(client, server)
    token = await refresh.get()
    assert token is not None
    events = record(client)
    redirect = await client.logout()
    assert redirect.url is None
    assert form_of(server.requests_to("/revoke")[0]) == {
        "token": token.expose(),
        "token_type_hint": "refresh_token",
        "client_id": "app",
    }
    assert await refresh.get() is None
    assert events == [LoggedOutEvent("user")]


async def test_logout_during_a_refresh_does_not_bring_the_tokens_back() -> None:
    server = FakeAuthServer()
    tokens = MemoryTokenStorage()
    refresh = MemoryRefreshTokenStorage()
    client = make_client(server, token_storage=tokens, refresh_token_storage=refresh)
    await sign_in(client, server)
    gate = asyncio.Event()
    entered = asyncio.Event()
    original = server._token  # pyright: ignore[reportPrivateUsage]

    async def slow_token(request: Request) -> Response:
        entered.set()
        await gate.wait()
        return original(request)

    server.override("/token", slow_token)
    refreshing = asyncio.ensure_future(client.refresh())
    await entered.wait()
    await client.logout()
    gate.set()
    with pytest.raises(InvalidGrantError, match="session changed"):
        await refreshing
    assert await tokens.get() is None
    assert await refresh.get() is None


async def test_logout_clears_even_when_revocation_fails() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    await sign_in(client, server)
    server.override("/revoke", json_response(503, {}))
    await client.logout()
    assert await client.get_session() == SIGNED_OUT


async def test_logout_revokes_even_when_clearing_fails() -> None:
    server = FakeAuthServer()

    class Sticky(MemoryTokenStorage):
        async def clear(self) -> None:
            raise OSError("cannot clear")

    client = make_client(server, token_storage=Sticky())
    await sign_in(client, server)
    events = record(client)
    with pytest.raises(OSError, match="cannot clear"):
        await client.logout()
    assert len(server.requests_to("/revoke")) == 1
    assert events == []


async def test_logout_signs_out_when_stores_cannot_be_read() -> None:
    class BrokenRefresh(MemoryRefreshTokenStorage):
        async def get(self) -> Secret | None:
            raise OSError("down")

    class BrokenTokens(MemoryTokenStorage):
        async def get(self) -> TokenBundle | None:
            raise OSError("down")

    server = FakeAuthServer()
    client = make_client(server, refresh_token_storage=BrokenRefresh())
    events = record(client)
    await client.logout()
    assert events == [LoggedOutEvent("user")]
    client = make_client(server, token_storage=BrokenTokens())
    await client.logout()
    assert server.requests_to("/revoke") == []


async def test_logout_returns_the_end_session_url_with_hint() -> None:
    server = FakeAuthServer(id_token_claims={"sub": "u"})
    client = make_client(server, issuer=ISSUER)
    tokens = await sign_in(client, server)
    redirect = await client.logout(return_to="https://app.example.com/bye")
    assert redirect.url is not None
    assert redirect.url.startswith(f"{END_SESSION_URL}?")
    query = query_of(redirect.url)
    assert tokens.id_token is not None
    assert query["id_token_hint"] == tokens.id_token.expose()
    assert query["post_logout_redirect_uri"] == "https://app.example.com/bye"


async def test_logout_without_discovery_returns_no_url() -> None:
    server = FakeAuthServer()
    client = make_client(server, issuer=ISSUER)
    server.override("/.well-known/oauth-authorization-server", json_response(500, {}))
    server.override("/.well-known/openid-configuration", json_response(500, {}))
    assert (await client.logout()).url is None


# Discovery -----------------------------------------------------------------------


async def test_discovers_on_first_endpoint_need_and_caches() -> None:
    server = FakeAuthServer()
    client = make_client(server, issuer=ISSUER)
    await client.login()
    await client.login()
    assert len(server.requests_to("/.well-known/oauth-authorization-server")) == 1
    assert client.metadata is not None
    assert client.metadata["issuer"] == ISSUER
    assert client.end_session_endpoint == END_SESSION_URL
    discovery = server.requests_to("/.well-known/oauth-authorization-server")[0]
    assert discovery.header("accept") == "application/json"


async def test_discovery_expires_after_its_ttl() -> None:
    server = FakeAuthServer()
    clock = ManualClock(NOW)
    client = make_client(server, issuer=ISSUER, clock=clock)
    await client.discover()
    clock.advance(timedelta(hours=1, seconds=1))
    await client.discover()
    assert len(server.requests_to("/.well-known/oauth-authorization-server")) == 2


async def test_discovery_falls_back_to_openid_configuration() -> None:
    server = FakeAuthServer()
    metadata = dict(server.metadata)
    server.override("/.well-known/oauth-authorization-server", json_response(404, {}))
    server.override("/.well-known/openid-configuration", json_response(200, metadata))
    client = make_client(server, issuer=ISSUER)
    assert (await client.discover())["issuer"] == ISSUER


async def test_discovery_reports_the_last_failure() -> None:
    server = FakeAuthServer()
    server.override("/.well-known/oauth-authorization-server", json_response(404, {}))
    server.override("/.well-known/openid-configuration", json_response(503, {}))
    with pytest.raises(OAuth2Error, match="discovery endpoint: HTTP 503") as caught:
        await make_client(server, issuer=ISSUER).discover()
    assert caught.value.status == 503


async def test_discovery_without_issuer_is_refused() -> None:
    with pytest.raises(RuntimeError, match="requires `issuer`"):
        await make_client(FakeAuthServer()).discover()


async def test_concurrent_discovery_shares_one_fetch() -> None:
    server = FakeAuthServer()
    client = make_client(server, issuer=ISSUER)
    await asyncio.gather(client.discover(), client.discover(), client.login())
    assert len(server.requests_to("/.well-known/oauth-authorization-server")) == 1


@pytest.mark.parametrize(
    ("issuer", "ok"),
    [(ISSUER, True), (f"{ISSUER}/", True), ("https://other.example", False), (None, False)],
)
async def test_discovery_checks_the_issuer(issuer: str | None, ok: bool) -> None:
    server = FakeAuthServer()
    metadata = {**server.metadata, "issuer": issuer}
    if issuer is None:
        del metadata["issuer"]
    server.override("/.well-known/oauth-authorization-server", json_response(200, metadata))
    server.override("/.well-known/openid-configuration", json_response(200, metadata))
    client = make_client(server, issuer=ISSUER)
    if ok:
        await client.discover()
    else:
        with pytest.raises(ServerError, match="RFC 8414"):
            await client.discover()


async def test_discovery_follows_same_origin_redirects_only() -> None:
    server = FakeAuthServer()
    server.override(
        "/.well-known/oauth-authorization-server",
        Response(status=302, headers=(("location", "/meta"),)),
    )
    server.override("/meta", json_response(200, server.metadata))
    client = make_client(server, issuer=ISSUER)
    await client.discover()
    server.override(
        "/.well-known/oauth-authorization-server",
        Response(status=302, headers=(("location", "https://evil.example/meta"),)),
    )
    server.override(
        "/.well-known/openid-configuration",
        Response(status=302, headers=(("location", "https://evil.example/meta"),)),
    )
    with pytest.raises(ServerError, match="only within the issuer's origin"):
        await make_client(server, issuer=ISSUER).discover()


async def test_discovery_gives_up_after_ten_redirects() -> None:
    server = FakeAuthServer()
    for path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
        server.override(path, Response(status=302, headers=(("location", path),)))
    with pytest.raises(ServerError, match="redirect"):
        await make_client(server, issuer=ISSUER).discover()
    assert len(server.requests_to("/.well-known/openid-configuration")) == 11


async def test_discovery_uses_a_shared_cache() -> None:
    server = FakeAuthServer()
    cache = MemoryDiscoveryCache(clock=ManualClock(NOW))
    await make_client(server, issuer=ISSUER, discovery_cache=cache).discover()
    await make_client(server, issuer=ISSUER, discovery_cache=cache).discover()
    assert len(server.requests_to("/.well-known/oauth-authorization-server")) == 1


async def test_unsafe_discovery_document_is_neither_adopted_nor_cached() -> None:
    server = FakeAuthServer()
    server.metadata["token_endpoint"] = "http://auth.example.com/token"
    cache = MemoryDiscoveryCache(clock=ManualClock(NOW))
    client = make_client(server, issuer=ISSUER, discovery_cache=cache)
    with pytest.raises(ServerError, match="token_endpoint"):
        await client.discover()
    assert client.metadata is None
    server.metadata["token_endpoint"] = TOKEN_URL
    await client.discover()


async def test_refuses_unsafe_endpoints_handed_back_by_a_cache() -> None:
    class Poisoned:
        async def resolve(self, issuer: str, load: Any) -> DiscoveryCacheEntry:
            return DiscoveryCacheEntry(
                {"issuer": ISSUER, "token_endpoint": "javascript:alert(1)"}, None
            )

    client = make_client(FakeAuthServer(), issuer=ISSUER, discovery_cache=Poisoned())
    with pytest.raises(ServerError, match="must use https"):
        await client.discover()


# Endpoint schemes and private networks ---------------------------------------------


@pytest.mark.parametrize(
    "url",
    ["http://auth.example.com/token", "ftp://auth.example.com/token", "not a url", "/token"],
)
def test_refuses_unsafe_configured_endpoints(url: str) -> None:
    with pytest.raises(ValueError, match=r"endpoints\.token"):
        make_client(FakeAuthServer(), endpoints=AuthorizationServerEndpoints(token=url))


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8080/token",
        "http://app.localhost/token",
        "http://127.0.0.1/token",
        "http://[::1]/token",
    ],
)
def test_accepts_plain_http_on_loopback(url: str) -> None:
    make_client(FakeAuthServer(), endpoints=AuthorizationServerEndpoints(token=url))


def test_allow_insecure_endpoints() -> None:
    with pytest.raises(ValueError, match="allow_insecure_endpoints=True"):
        make_client(FakeAuthServer(), issuer="http://auth.internal")
    make_client(FakeAuthServer(), issuer="http://auth.internal", allow_insecure_endpoints=True)
    with pytest.raises(ValueError, match="issuer"):
        make_client(FakeAuthServer(), issuer="ftp://auth.internal", allow_insecure_endpoints=True)


async def test_private_network_refusal() -> None:
    server = FakeAuthServer()
    client = make_client(
        server,
        allow_private_network=False,
        endpoints=AuthorizationServerEndpoints(token="http://127.0.0.1/token"),
    )
    with pytest.raises(PrivateNetworkRefusedError, match="private network"):
        await client.exchange_refresh_token("r")
    for url in (
        "http://169.254.169.254/latest",
        "https://[fd00::1]/x",
        "https://[::ffff:10.0.0.1]/x",
        "https://localhost./x",
        "https://10.0.0.1/x",
    ):
        with pytest.raises(PrivateNetworkRefusedError):
            await client.fetch(Request(method="GET", url=url))
    assert server.requests == []
    server.override("/x", Response(status=204))
    await client.fetch(Request(method="GET", url="https://api.example.com/x"))
    await client.fetch(Request(method="GET", url="https://8.8.8.8/x"))


async def test_private_issuer_is_refused_before_discovery() -> None:
    server = FakeAuthServer()
    client = make_client(server, issuer="http://localhost:9000", allow_private_network=False)
    with pytest.raises(PrivateNetworkRefusedError):
        await client.discover()
    assert server.requests == []


# Response hardening ------------------------------------------------------------------


def _token_response(raw_expires_in: str) -> Response:
    body = '{"access_token": "a", "token_type": "Bearer", "expires_in": ' + raw_expires_in + "}"
    return Response(status=200, headers=(("content-type", "application/json"),), body=body.encode())


async def test_an_integer_expires_in_sets_the_expiry() -> None:
    server = FakeAuthServer()
    server.override("/token", _token_response("3600"))
    result = await make_client(server).exchange_refresh_token("r")
    assert result.tokens.access_token_expires_at == NOW + timedelta(seconds=3600)


async def test_an_expires_in_of_zero_is_already_expired() -> None:
    server = FakeAuthServer()
    server.override("/token", _token_response("0"))
    result = await make_client(server).exchange_refresh_token("r")
    assert result.tokens.access_token_expires_at == NOW


@pytest.mark.parametrize(
    "raw",
    [
        '"soon"',
        '""',
        "-60",
        "1.5",
        "0.0",
        '"0"',
        '"3600"',
        "true",
        "[]",
        "{}",
        "null",
        "1e306",
        '"1e3"',
        '"\\u0663"',
    ],
)
async def test_refuses_an_expires_in_that_is_not_a_non_negative_integer(raw: str) -> None:
    server = FakeAuthServer()
    server.override("/token", _token_response(raw))
    with pytest.raises(ServerError, match="expires_in"):
        await make_client(server).exchange_refresh_token("r")


async def test_refuses_a_non_finite_expires_in() -> None:
    server = FakeAuthServer()
    server.override("/token", _token_response("1e400"))
    with pytest.raises(ServerError):
        await make_client(server).exchange_refresh_token("r")


async def test_token_type_dpop_is_case_insensitive() -> None:
    server = FakeAuthServer(token_type="dPoP")
    result = await make_client(server, dpop=True).exchange_refresh_token(
        server.mint_refresh_token()
    )
    assert result.tokens.token_type == "DPoP"
    server = FakeAuthServer(token_type="bEaReR")
    result = await make_client(server).exchange_refresh_token(server.mint_refresh_token())
    assert result.tokens.token_type == "Bearer"


@pytest.mark.parametrize("token_type", ["mac", "", None, "Bearer DPoP", "dpo\u212a", 7])
async def test_refuses_a_token_type_it_does_not_recognize(token_type: object) -> None:
    server = FakeAuthServer()
    server.override(
        "/token",
        json_response(200, {"access_token": "a", "token_type": token_type, "refresh_token": "r2"}),
    )
    with pytest.raises(ServerError, match="token_type"):
        await make_client(server).exchange_refresh_token("r")


@pytest.mark.parametrize(
    ("response", "match"),
    [
        (
            Response(status=200, headers=(("content-type", "text/html"),), body=b"<html>"),
            "not valid",
        ),
        (json_response(200, [1]), "a JSON array where a JSON object"),
        (json_response(200, None), "JSON null"),
        (json_response(200, "x"), "a JSON string"),
        (json_response(200, 1), "a JSON number"),
        (json_response(200, True), "a JSON boolean"),
        (json_response(200, {"token_type": "Bearer"}), 'no "access_token"'),
        (json_response(200, {"access_token": ""}), 'no "access_token"'),
        (Response(status=302, headers=(("location", "https://x.example"),)), "redirect"),
        (Response(status=200, body=b"x" * (64 * 1024 + 1)), "exceeded 65536 bytes"),
        (Response(status=500), "token endpoint: HTTP 500"),
    ],
)
async def test_refuses_bad_token_responses(response: Response, match: str) -> None:
    server = FakeAuthServer()
    server.override("/token", response)
    with pytest.raises(ServerError, match=match) as caught:
        await make_client(server).exchange_refresh_token("r")
    assert caught.value.is_upstream


async def test_refuses_a_200_that_reports_an_error() -> None:
    server = FakeAuthServer()
    server.override("/token", json_response(200, {"access_token": "a", "error": "invalid_grant"}))
    with pytest.raises(InvalidGrantError):
        await make_client(server).exchange_refresh_token("r")


async def test_accepts_a_token_response_exactly_at_the_cap() -> None:
    server = FakeAuthServer()
    body = {"access_token": "a", "token_type": "Bearer", "pad": ""}
    size = len(json.dumps(body).encode())
    body["pad"] = "x" * (64 * 1024 - size)
    encoded = json.dumps(body).encode()
    assert len(encoded) == 64 * 1024
    server.override("/token", Response(status=200, body=encoded))
    await make_client(server).exchange_refresh_token("r")


async def test_reads_the_code_out_of_an_oversized_or_broken_error_body() -> None:
    server = FakeAuthServer()
    big = b'{"error":"invalid_grant","pad":"' + b"x" * (70 * 1024) + b'"}'
    server.override("/token", Response(status=400, body=big))
    with pytest.raises(InvalidGrantError) as caught:
        await make_client(server).exchange_refresh_token("r")
    assert caught.value.status == 400
    server.override("/token", Response(status=400, body=b'{"error": "slow_down", oops'))
    with pytest.raises(OAuth2Error) as other:
        await make_client(server).exchange_refresh_token("r")
    assert other.value.code == "slow_down"


async def test_caps_a_hostile_error_description() -> None:
    server = FakeAuthServer()
    server.override(
        "/token",
        json_response(
            400, {"error": "invalid_grant", "error_description": "a\r\n\x00b" + "x" * 500}
        ),
    )
    with pytest.raises(InvalidGrantError) as caught:
        await make_client(server).exchange_refresh_token("r")
    assert caught.value.description.startswith("a b")
    assert len(caught.value.description) == 200


async def test_unreachable_endpoint_is_temporarily_unavailable() -> None:
    server = FakeAuthServer()

    def fail(request: Request) -> Response:
        raise OSError("connection refused")

    server.override("/token", fail)
    with pytest.raises(TemporarilyUnavailableError, match="connection refused") as caught:
        await make_client(server).exchange_refresh_token("r")
    assert isinstance(caught.value.__cause__, OSError)


async def test_stalled_endpoint_times_out() -> None:
    server = FakeAuthServer()

    async def stall(request: Request) -> Response:
        await asyncio.sleep(10)
        raise AssertionError("unreachable")

    for path in ("/token", "/introspect", "/userinfo", "/revoke", "/device_authorization"):
        server.override(path, stall)
    client = make_client(server, timeout=timedelta(milliseconds=20), client_secret="s")
    calls = [
        client.exchange_refresh_token("r"),
        client.introspect("t"),
        client.revoke("t"),
        client.start_device_authorization(),
    ]
    for call in calls:
        with pytest.raises(TemporarilyUnavailableError, match="timed out"):
            await call


async def test_refused_transport_request_is_server_error() -> None:
    server = FakeAuthServer()

    def refuse(request: Request) -> Response:
        raise RequestRefusedError("private address")

    server.override("/token", refuse)
    with pytest.raises(ServerError, match="was refused"):
        await make_client(server).exchange_refresh_token("r")


async def test_upstream_mark_on_every_client_error() -> None:
    class Failing(MemoryTokenStorage):
        async def get(self) -> TokenBundle | None:
            raise InvalidRequestError("from the app's store")

    client = make_client(FakeAuthServer(), token_storage=Failing())
    with pytest.raises(InvalidRequestError) as caught:
        await client.get_access_token()
    assert caught.value.is_upstream


# Authorization response issuer (RFC 9207) ----------------------------------------------


async def test_accepts_the_issuer_on_a_round_trip() -> None:
    server = FakeAuthServer()
    server.metadata["authorization_response_iss_parameter_supported"] = True
    client = make_client(server, issuer=ISSUER)
    redirect = await client.login()
    await client.handle_authorization_callback(server.authorize(redirect.url, iss=ISSUER))


@pytest.mark.parametrize(
    ("suffix", "supported", "match"),
    [
        ("&iss=https://evil.example", False, "does not match"),
        ("", True, "missing `iss`"),
        (f"&iss={ISSUER}&iss={ISSUER}", True, "more than one"),
    ],
)
async def test_refuses_a_bad_iss_without_redeeming(
    suffix: str,
    supported: bool,
    match: str,
) -> None:
    server = FakeAuthServer()
    server.metadata["authorization_response_iss_parameter_supported"] = supported
    client = make_client(server, issuer=ISSUER)
    redirect = await client.login()
    events = record(client)
    with pytest.raises(InvalidRequestError, match=match):
        await client.handle_authorization_callback(server.authorize(redirect.url) + suffix)
    assert server.requests_to("/token") == []
    assert isinstance(events[0], ErrorEvent)
    with pytest.raises(InvalidRequestError, match=match):
        await client.verify_authorization_response_issuer(server.authorize(redirect.url) + suffix)


async def test_iss_refusal_wins_over_an_error_response() -> None:
    server = FakeAuthServer()
    client = make_client(server, issuer=ISSUER)
    with pytest.raises(InvalidRequestError, match="does not match"):
        await client.handle_authorization_callback("error=access_denied&iss=https://evil.example")


async def test_iss_at_the_login_origin_is_accepted() -> None:
    server = FakeAuthServer()
    client = make_client(server, issuer=ISSUER)
    redirect = await client.login(origin="https://tenant.example.com")
    callback = server.authorize(redirect.url, iss="https://tenant.example.com")
    await client.verify_authorization_response_issuer(callback, origin="https://tenant.example.com")
    with pytest.raises(InvalidRequestError):
        await client.verify_authorization_response_issuer(callback)


async def test_iss_must_match_exactly() -> None:
    server = FakeAuthServer()
    server.metadata["authorization_response_iss_parameter_supported"] = True
    client = make_client(server, issuer=ISSUER)
    redirect = await client.login()
    with pytest.raises(InvalidRequestError, match="does not match"):
        await client.handle_authorization_callback(server.authorize(redirect.url, iss=ISSUER + "/"))
    assert server.requests_to("/token") == []


async def test_error_response_without_an_advertised_iss_is_refused() -> None:
    server = FakeAuthServer()
    server.metadata["authorization_response_iss_parameter_supported"] = True
    client = make_client(server, issuer=ISSUER)
    with pytest.raises(InvalidRequestError, match="missing `iss`"):
        await client.handle_authorization_callback("error=access_denied")


async def test_retargeted_issuer_keeps_its_path() -> None:
    server = FakeAuthServer()
    issuer = ISSUER + "/tenants/a"
    server.metadata["issuer"] = issuer
    server.override(
        "/tenants/a/.well-known/oauth-authorization-server",
        json_response(200, server.metadata),
    )
    client = make_client(server, issuer=issuer)
    origin = "https://tenant.example.com"
    await client.verify_authorization_response_issuer(f"iss={origin}/tenants/a", origin=origin)
    with pytest.raises(InvalidRequestError):
        await client.verify_authorization_response_issuer(f"iss={origin}", origin=origin)


async def test_origin_round_trip_redeems_with_the_origin_redirect_uri() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    origin = "https://tenant.example.com"
    redirect = await client.login(origin=origin)
    callback = server.authorize(redirect.url)
    result = await client.handle_authorization_callback(callback, origin=origin)
    assert result.tokens.access_token.expose()
    assert form_of(server.requests_to("/token")[0])["redirect_uri"] == origin + "/callback"


async def test_callback_url_is_refused() -> None:
    client = make_client(FakeAuthServer())
    for url in ("https://app.example.com/callback?code=c&state=s", "/callback?code=c&state=s"):
        with pytest.raises(TypeError, match="not its URL"):
            await client.handle_authorization_callback(url)


async def test_callback_error_text_is_sanitized() -> None:
    client = make_client(FakeAuthServer())
    with pytest.raises(OAuth2Error) as caught:
        await client.handle_authorization_callback(
            "error=access%0D%0Adenied&error_description=" + "x" * 500 + "%0Ainjected"
        )
    assert caught.value.code == "access denied"
    assert "\n" not in str(caught.value)
    assert len(str(caught.value.detail)) <= 200


@pytest.mark.parametrize(
    ("suffix", "match"),
    [
        ("&iss=https://evil.example", "does not match"),
        (f"&iss={ISSUER}/", "does not match"),
        ("&iss=", "does not match"),
        (f"&iss={ISSUER}&iss={ISSUER}", "more than one"),
    ],
)
async def test_fixed_endpoints_refuse_an_iss_other_than_the_expected_issuer(
    suffix: str, match: str
) -> None:
    server = FakeAuthServer()
    client = make_client(server)
    redirect = await client.login()
    with pytest.raises(InvalidRequestError, match=match):
        await client.handle_authorization_callback(server.authorize(redirect.url) + suffix)
    assert server.requests_to("/token") == []


@pytest.mark.parametrize("suffix", ["", f"&iss={ISSUER}"])
async def test_fixed_endpoints_accept_the_expected_issuer_or_no_iss(suffix: str) -> None:
    server = FakeAuthServer()
    client = make_client(server)
    redirect = await client.login()
    await client.handle_authorization_callback(server.authorize(redirect.url) + suffix)
    assert len(server.requests_to("/token")) == 1
    assert server.requests_to("/.well-known/oauth-authorization-server") == []


async def test_fixed_endpoints_accept_the_expected_issuer_at_the_login_origin() -> None:
    client = make_client(FakeAuthServer())
    origin = "https://tenant.example.com"
    await client.verify_authorization_response_issuer(f"iss={origin}", origin=origin)
    with pytest.raises(InvalidRequestError, match="does not match"):
        await client.verify_authorization_response_issuer(f"iss={origin}")


async def test_without_an_expected_issuer_the_iss_is_not_checked() -> None:
    client = DirectClient(
        client_id="app", endpoints=AuthorizationServerEndpoints(token=ENDPOINTS.token)
    )
    await client.verify_authorization_response_issuer("iss=https://evil.example")


# Lifetime ---------------------------------------------------------------------------------


async def test_owned_transport_is_closed_and_refused_after() -> None:
    client = DirectClient(client_id="app", endpoints=ENDPOINTS, expected_issuer=ISSUER)
    async with client:
        assert client._http() is client._http()  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(RuntimeError, match="closed"):
        client._http()  # pyright: ignore[reportPrivateUsage]


async def test_aclose_waits_for_an_in_flight_refresh() -> None:
    server = FakeAuthServer()
    client = make_client(server)
    await sign_in(client, server)
    gate = asyncio.Event()
    original = server._token  # pyright: ignore[reportPrivateUsage]

    async def slow_token(request: Request) -> Response:
        await gate.wait()
        return original(request)

    server.override("/token", slow_token)
    refreshing = asyncio.ensure_future(client.refresh())
    await asyncio.sleep(0)
    closing = asyncio.ensure_future(client.aclose())
    await asyncio.sleep(0.01)
    assert not closing.done()
    gate.set()
    await closing
    assert refreshing.done()
    assert (await refreshing).expose()


async def test_subscription_ends() -> None:
    server = FakeAuthServer(client_secret="s")
    client = make_client(server)
    events: list[OAuth2ClientEvent] = []
    with client.subscribe(events.append) as subscription:
        await client.get_client_credentials_token()
    assert subscription.listener == events.append
    await client.get_client_credentials_token()
    subscription.unsubscribe()
    assert len(events) == 1


async def test_a_raising_listener_is_logged_and_skipped(caplog: pytest.LogCaptureFixture) -> None:
    server = FakeAuthServer(client_secret="s")
    client = make_client(server)

    def boom(event: OAuth2ClientEvent) -> None:
        raise ValueError("listener bug")

    events: list[OAuth2ClientEvent] = []
    client.subscribe(boom)
    client.subscribe(events.append)
    await client.get_client_credentials_token()
    assert len(events) == 1
    assert "listener raised" in caplog.text

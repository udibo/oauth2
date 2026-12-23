"""The Flask adapter: blueprints, views and decorators through Flask's test client.

Flask runs views with no event loop, so the core runs on the shared
:class:`~udibo.oauth2.sync.LoopRunner`, and each test builds its fixtures
there too.
"""

from __future__ import annotations

import base64
import io
import json
from collections.abc import Coroutine
from datetime import timedelta
from typing import Any, TypeVar

import pytest
from flask import Flask, abort, request
from werkzeug.middleware.proxy_fix import ProxyFix

from tests._bff import ISSUER, TEST_CLIENT, App, Fixture, build_fixture
from tests.test_bff_protect import _session_cookie as session_cookie  # pyright: ignore[reportPrivateUsage]
from tests.test_resource_server import NOW, Tokens, server, token
from udibo.oauth2 import Client as OAuthClient
from udibo.oauth2 import RequireConditions, Scope, User
from udibo.oauth2.bff import BackchannelLogoutOptions, EncryptedCookieSessionStore
from udibo.oauth2.bff.testing import create_test_session
from udibo.oauth2.endpoints import Endpoint
from udibo.oauth2.flask import (
    PROXIED_METHODS,
    authorization_server_blueprint,
    bff_blueprint,
    bff_protect,
    bff_proxy,
    endpoint_view,
    from_flask_request,
    get_context,
    identity_blueprint,
    protect,
    require,
    to_flask_response,
)
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthorizeAuthenticationRequest,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.sync import default_runner
from udibo.oauth2.testing import ManualClock
from udibo.oauth2.transport import HttpLimits

from ._server_fixtures import create_test_server

T = TypeVar("T")
AS_CLIENT = OAuthClient(id="client-1", grants=("client_credentials",), redirect_uris=())
BASIC = "Basic " + base64.b64encode(b"client-1:secret").decode()
FORM = "application/x-www-form-urlencoded"


def run(coroutine: Coroutine[Any, Any, T]) -> T:
    return default_runner().run(coroutine)


async def no_user(_request: Request, _authentication: AuthorizeAuthenticationRequest[Any]) -> None:
    return None


async def _server(**options: Any) -> Any:
    test = create_test_server(**options)
    await test.services.user_service.add(User(id="user-1", username="user"), "password")
    await test.services.client_service.add(AS_CLIENT, "secret", "user-1")
    return test.server


def _with_cookie(client: Any, cookie: str) -> Any:
    name, _, value = cookie.partition("=")
    client.set_cookie(name, value)
    return client


def _app() -> Flask:
    app = Flask(__name__)
    app.config["TESTING"] = True
    return app


# The authorization server ----------------------------------------------------


def test_serves_the_endpoints() -> None:
    app = _app()
    app.register_blueprint(
        authorization_server_blueprint(run(_server()), authenticate_user=no_user)
    )
    client = app.test_client()
    metadata = client.get("/.well-known/oauth-authorization-server")
    assert metadata.status_code == 200
    assert metadata.json is not None
    assert metadata.json["token_endpoint"].endswith("/token")
    head = client.head("/.well-known/oauth-authorization-server")
    assert head.status_code == 200
    assert head.data == b""
    wrong = client.put("/token")
    assert wrong.status_code == 405
    assert wrong.headers["allow"] == "POST"
    issued = client.post(
        "/token",
        data="grant_type=client_credentials",
        content_type=FORM,
        headers={"authorization": BASIC},
    )
    assert issued.status_code == 200, issued.data
    assert json.loads(issued.data)["token_type"] == "Bearer"
    assert issued.headers["cache-control"] == "no-store"
    assert client.get("/authorize?client_id=x").status_code == 401


def test_refuses_a_body_past_the_limit() -> None:
    app = _app()
    app.register_blueprint(
        authorization_server_blueprint(run(_server(max_body_bytes=16)), authenticate_user=no_user)
    )
    response = app.test_client().post(
        "/token", data="grant_type=client_credentials&x=" + "a" * 64, content_type=FORM
    )
    assert response.status_code == 413
    assert json.loads(response.data)["error"] == "invalid_request"


def test_refuses_a_host_outside_trusted_hosts() -> None:
    app = _app()
    app.config["TRUSTED_HOSTS"] = ["auth.example.com"]
    app.register_blueprint(
        authorization_server_blueprint(run(_server()), authenticate_user=no_user)
    )
    client = app.test_client()
    assert client.get("/jwks", base_url="http://evil.example").status_code == 400
    assert (
        client.get(
            "/.well-known/oauth-authorization-server", base_url="http://auth.example.com"
        ).status_code
        == 200
    )


def test_serves_one_endpoint_at_a_path_of_its_own() -> None:
    server_ = run(_server())
    app = _app()
    # No methods= or endpoint=: the views carry their own.
    app.add_url_rule("/oauth/token", view_func=endpoint_view(server_, Endpoint.TOKEN))
    app.add_url_rule("/oauth/revoke", view_func=endpoint_view(server_, Endpoint.REVOCATION))
    client = app.test_client()
    issued = client.post(
        "/oauth/token",
        data="grant_type=client_credentials",
        content_type=FORM,
        headers={"authorization": BASIC},
    )
    assert issued.status_code == 200
    # The core answers every method, OPTIONS included.
    for method in ("GET", "OPTIONS", "DELETE"):
        refused = client.open("/oauth/token", method=method)
        assert refused.status_code == 405, method
        assert refused.headers["allow"] == "POST"
    assert callable(endpoint_view(server_, Endpoint.AUTHORIZATION, authenticate_user=no_user))
    with pytest.raises(TypeError, match="authenticate_user"):
        endpoint_view(server_, Endpoint.AUTHORIZATION)
    with pytest.raises(TypeError, match="Endpoint"):
        endpoint_view(server_, "token")  # type: ignore[arg-type]


def test_refuses_a_server_that_raises_its_errors() -> None:
    raising = create_test_server(throw_on_error=True).server
    with pytest.raises(ValueError, match="throw_on_error"):
        authorization_server_blueprint(raising, authenticate_user=no_user)
    with pytest.raises(ValueError, match="throw_on_error"):
        endpoint_view(raising, Endpoint.TOKEN)
    with pytest.raises(TypeError, match="LoopRunner"):
        authorization_server_blueprint(
            create_test_server().server,
            authenticate_user=no_user,
            runner=object(),  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match="authenticate_user"):
        authorization_server_blueprint(create_test_server().server, authenticate_user=None)  # type: ignore[arg-type]


# The resource server -----------------------------------------------------------


def _rs() -> Any:
    return server(
        token(claims={"roles": ["editor"]}),
        token("reader", scope=Scope("read")),
        clock=ManualClock(NOW),
    )


def _who() -> dict[str, Any]:
    context = get_context()
    return {"client": context.client.id, "scope": str(context.scope)}


def _rs_app(rs: Any) -> Flask:
    app = _app()
    editor = RequireConditions(role=("editor",))

    @app.get("/me")
    @protect(rs)
    def me() -> dict[str, Any]:
        return _who()

    @app.get("/me-async")
    @protect(rs)
    async def me_async() -> dict[str, Any]:
        return _who()

    @app.get("/write")
    @protect(rs, "write")
    def write() -> dict[str, Any]:
        return _who()

    @app.get("/edit")
    @require(rs, editor)
    def edit() -> dict[str, Any]:
        return _who()

    @app.get("/nested")
    @protect(rs, "read")
    @require(rs, editor)
    def nested() -> dict[str, Any]:
        return _who()

    @app.post("/form")
    @protect(rs)
    def form() -> str:
        get_context()
        return request.form.get("note", "")

    return app


@pytest.mark.parametrize("route", ["/me", "/me-async"])
def test_protect_answers_with_the_resource_servers_response(route: str) -> None:
    client = _rs_app(_rs()).test_client()
    missing = client.get(route)
    assert missing.status_code == 401
    assert missing.headers["www-authenticate"].startswith("Bearer")
    ok = client.get(route, headers={"authorization": "Bearer token-1"})
    assert ok.status_code == 200
    assert ok.json == {"client": "client-1", "scope": "read write"}
    bad = client.get(route, headers={"authorization": "Bearer nope"})
    assert 'error="invalid_token"' in bad.headers["www-authenticate"]


def test_protect_requires_the_scope_and_require_its_conditions() -> None:
    client = _rs_app(_rs()).test_client()
    short = client.get("/write", headers={"authorization": "Bearer reader"})
    assert short.status_code == 403
    assert 'error="insufficient_scope"' in short.headers["www-authenticate"]
    assert client.get("/edit", headers={"authorization": "Bearer token-1"}).status_code == 200
    assert client.get("/edit", headers={"authorization": "Bearer reader"}).status_code == 403
    assert client.get("/nested", headers={"authorization": "Bearer reader"}).status_code == 403


def test_an_inner_guard_reuses_the_outer_guards_context() -> None:
    store = Tokens({"token-1": token(claims={"roles": ["editor"]})})
    rs = ResourceServer(
        services=ResourceServerServices(token_service=store), clock=ManualClock(NOW)
    )
    response = _rs_app(rs).test_client().get("/nested", headers={"authorization": "Bearer token-1"})
    assert response.status_code == 200
    assert store.seen == ["token-1"]


def test_a_form_token_leaves_the_form_readable() -> None:
    client = _rs_app(_rs()).test_client()
    response = client.post("/form", data="access_token=token-1&note=hello", content_type=FORM)
    assert response.status_code == 200
    assert response.data == b"hello"


def test_a_form_token_past_the_limit_is_not_read() -> None:
    rs = server(token(), clock=ManualClock(NOW), max_token_body_bytes=16)
    response = (
        _rs_app(rs)
        .test_client()
        .post("/form", data="access_token=token-1&note=" + "a" * 64, content_type=FORM)
    )
    assert response.status_code == 401


def test_a_context_of_another_server_is_not_reused() -> None:
    first, second = _rs(), server(clock=ManualClock(NOW))
    app = _app()

    @app.get("/both")
    @protect(second)
    @protect(first)
    def both() -> dict[str, Any]:
        return _who()

    assert (
        app.test_client().get("/both", headers={"authorization": "Bearer token-1"}).status_code
        == 401
    )


def test_requests_in_one_app_context_never_share_a_context() -> None:
    app = _rs_app(_rs())
    client = app.test_client()
    with app.app_context():
        ok = client.get("/me", headers={"authorization": "Bearer token-1"})
        assert ok.status_code == 200
        assert client.get("/me").status_code == 401
        assert client.get("/edit", headers={"authorization": "Bearer reader"}).status_code == 403


def test_a_guard_above_the_route_decorator_is_not_in_the_route() -> None:
    # Documented misuse: what Flask routes is the undecorated view.
    app = _app()
    rs = _rs()

    def view() -> str:
        return "open"

    guarded = protect(rs)(view)
    app.get("/open")(view)
    app.get("/closed")(protect(rs)(lambda: "closed"))
    assert guarded is not view
    assert app.test_client().get("/open").status_code == 200
    assert app.test_client().get("/closed").status_code == 401


def test_a_chunked_form_token_is_not_read() -> None:
    # A body of unknown length presents no form token: refused, never read.
    response = (
        _rs_app(_rs())
        .test_client()
        .post(
            "/form",
            input_stream=io.BytesIO(b"access_token=token-1&note=hi"),
            headers={"content-type": FORM, "transfer-encoding": "chunked"},
        )
    )
    assert response.status_code == 401


def test_guards_refuse_a_host_outside_trusted_hosts() -> None:
    app = _rs_app(_rs())
    app.config["TRUSTED_HOSTS"] = ["auth.example.com"]
    response = app.test_client().get(
        "/me", headers={"authorization": "Bearer token-1"}, base_url="http://evil.example"
    )
    assert response.status_code == 400


def test_get_context_needs_a_guard() -> None:
    with pytest.raises(LookupError, match="no request"):
        get_context()
    with _app().test_request_context("/"), pytest.raises(LookupError, match="guard"):
        get_context()


def test_guards_check_their_arguments() -> None:
    rs = _rs()
    with pytest.raises(TypeError, match="RequireConditions"):
        require(rs, {"role": "editor"})  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="LoopRunner"):
        protect(rs, runner=object())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="Scope"):
        protect(rs, 3)  # type: ignore[arg-type]


# Conversion --------------------------------------------------------------------


def test_sends_every_header_pair() -> None:
    response = to_flask_response(
        Response(
            status=302,
            headers=(
                ("location", "/home"),
                ("set-cookie", "a=1; Path=/; HttpOnly"),
                ("set-cookie", "__Host-b=2; Path=/; Secure; Partitioned"),
                ("content-length", "99"),
            ),
        )
    )
    assert response.status_code == 302
    assert response.headers.getlist("set-cookie") == [
        "a=1; Path=/; HttpOnly",
        "__Host-b=2; Path=/; Secure; Partitioned",
    ]
    assert "content-type" not in response.headers
    assert response.headers["content-length"] == "0"


def test_converts_the_request_as_sent_behind_a_proxy() -> None:
    seen: list[Request] = []
    app = _app()
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)  # type: ignore[method-assign]

    @app.post("/raw/<path:rest>")
    def raw(rest: str) -> str:
        del rest
        seen.append(from_flask_request(max_body_bytes=100))
        return request.get_data(as_text=True)

    response = app.test_client().post(
        "/raw/a%2Fb?x=%20",
        data=b"body",
        content_type="text/plain",
        headers={"x-forwarded-proto": "https", "x-forwarded-host": "api.example.com"},
        environ_overrides={"RAW_URI": "/raw/a%2Fb?x=%20"},
    )
    assert response.data == b"body"
    converted = seen[0]
    assert converted.url == "https://api.example.com/raw/a%2Fb?x=%20"
    assert converted.body == b"body"
    assert converted.header("content-type") == "text/plain"
    assert "flask.request" in converted.extensions


def test_reads_at_most_the_limit() -> None:
    app = _app()
    outcomes: list[str] = []

    @app.post("/x")
    def x() -> str:
        try:
            from_flask_request(max_body_bytes=4)
        except Exception as error:  # noqa: BLE001 - the test records which
            outcomes.append(type(error).__name__)
        return ""

    client = app.test_client()
    client.post("/x", data=b"12345", content_type="text/plain")
    client.post(
        "/x",
        input_stream=io.BytesIO(b"12345"),
        content_type="text/plain",
        environ_overrides={"wsgi.input_terminated": True},
    )
    assert outcomes == ["RequestBodyTooLargeError", "RequestBodyTooLargeError"]


# The backend-for-frontend --------------------------------------------------------


async def _bff_fixture() -> tuple[Fixture, Any]:
    fixture = await build_fixture()
    return fixture, fixture.make_bff(resource_server=fixture.resource_server())


def test_serves_the_bff_routes() -> None:
    _, bff = run(_bff_fixture())
    app = _app()
    app.register_blueprint(bff_blueprint(bff))
    client = app.test_client()
    login = client.get("/auth/login?return_to=/dashboard")
    assert login.status_code == 302
    assert login.headers["location"].startswith(f"{ISSUER}/authorize?")
    assert login.headers.getlist("set-cookie")
    session = client.get("/auth/session")
    assert session.json == {"isAuthenticated": False, "user": None}
    assert client.put("/auth/session").status_code == 404
    app.config["TRUSTED_HOSTS"] = ["localhost"]
    assert client.get("/auth/session", base_url="http://evil.example").status_code == 400


def test_bff_protect_refuses_a_post_without_the_csrf_header() -> None:
    async def build() -> tuple[Any, str]:
        fixture = await build_fixture()
        bff = fixture.make_csrf_bff(resource_server=fixture.resource_server())
        return bff, await fixture.protected_session(bff)

    bff, cookie = run(build())
    app = _app()

    @app.post("/notes")
    @bff_protect(bff)
    def notes() -> dict[str, Any]:
        return _who()

    client = _with_cookie(app.test_client(), cookie)
    refused = client.post("/notes")
    assert refused.status_code == 403
    assert refused.json is not None
    assert refused.json["error"] == "csrf_validation_failed"
    assert client.post("/notes", headers={"x-csrf": "1"}).status_code == 200


def test_bff_protect_guards_a_view_by_the_session() -> None:
    async def build() -> tuple[Any, str]:
        fixture, bff = await _bff_fixture()
        return bff, await fixture.protected_session(bff)

    bff, cookie = run(build())
    app = _app()

    @app.get("/me")
    @bff_protect(bff)
    def me() -> dict[str, Any]:
        return _who()

    @app.get("/w")
    @bff_protect(bff, "nope")
    def w() -> dict[str, Any]:
        return _who()

    assert app.test_client().get("/me").status_code == 401
    client = _with_cookie(app.test_client(), cookie)
    ok = client.get("/me")
    assert ok.status_code == 200
    assert ok.json is not None
    assert ok.json["client"] == TEST_CLIENT.id
    assert client.get("/w").status_code == 403


def test_bff_protect_adds_the_cookies_a_refresh_set() -> None:
    async def build() -> tuple[Any, str]:
        fixture = await build_fixture()
        fixture.short_lived_access_tokens()
        bff = fixture.make_bff(
            resource_server=fixture.resource_server(),
            refresh_skew=timedelta(seconds=60),
            session_store=EncryptedCookieSessionStore(
                secret="0123456789abcdef0123456789abcdef", clock=fixture.clock
            ),
        )
        return bff, await session_cookie(fixture, App(bff))

    bff, session = run(build())
    app = _app()

    @app.get("/me")
    @bff_protect(bff)
    def me() -> dict[str, Any]:
        return _who()

    @app.get("/gone")
    @bff_protect(bff)
    def gone() -> str:
        abort(404)

    for path, status in (("/me", 200), ("/gone", 404)):
        response = _with_cookie(app.test_client(), f"oauth2_session={session}").get(path)
        assert response.status_code == status
        cookies = response.headers.getlist("set-cookie")
        assert len(cookies) == 1, path
        assert cookies[0].startswith("oauth2_session=")
        assert not cookies[0].startswith(f"oauth2_session={session};")


def test_bff_protect_answers_a_refusal_with_its_cookies() -> None:
    async def build() -> tuple[Any, str]:
        fixture = await build_fixture()
        bff = fixture.make_bff(
            resource_server=fixture.resource_server(), refresh_skew=timedelta(seconds=60)
        )
        cookie = await create_test_session(
            bff,
            refresh_token="never-issued",
            access_token_expires_at=fixture.clock.now() + timedelta(seconds=5),
        )
        return bff, cookie

    bff, cookie = run(build())
    app = _app()

    @app.get("/me")
    @bff_protect(bff)
    def me() -> dict[str, Any]:
        return _who()

    response = _with_cookie(app.test_client(), cookie).get("/me")
    assert response.status_code == 401
    assert response.headers.getlist("set-cookie")[0].startswith("oauth2_session=;")


def test_bff_proxy_forwards_with_the_sessions_token() -> None:
    calls: list[Request] = []

    class Upstream:
        async def send(self, request: Request, limits: HttpLimits, /) -> Response:
            del limits
            calls.append(request)
            return Response(status=200, headers=(("content-type", "application/json"),), body=b"[]")

    async def build() -> tuple[Any, str]:
        fixture, bff = await _bff_fixture()
        return bff, await fixture.protected_session(bff)

    bff, cookie = run(build())
    proxy = bff.proxy(
        "http://upstream.example/v1",
        strip_prefix="/api",
        transport=Upstream(),
        max_request_bytes=16,
    )
    app = _app()
    app.add_url_rule("/api/<path:rest>", view_func=bff_proxy(proxy))
    view: Any = app.view_functions["udibo_oauth2_bff_proxy"]
    assert sorted(view.methods) == sorted(PROXIED_METHODS)
    client = _with_cookie(app.test_client(), cookie)
    response = client.get("/api/notes?x=1")
    assert response.status_code == 200, response.data
    assert response.data == b"[]"
    assert calls[0].url == "http://upstream.example/v1/notes?x=1"
    assert (calls[0].header("authorization") or "").startswith("Bearer ")
    big = client.post(
        "/api/notes", data=b"x" * 64, content_type="text/plain", headers={"cookie": cookie}
    )
    assert big.status_code == 413
    assert len(calls) == 1


def test_serves_the_back_channel_route_when_configured() -> None:
    async def build() -> Any:
        fixture = await build_fixture()

        async def verify(_token: str) -> None:
            return None

        return fixture.make_bff(
            backchannel_logout=BackchannelLogoutOptions(verify_logout_token=verify)
        )

    bff = run(build())
    app = _app()
    app.register_blueprint(bff_blueprint(bff))
    response = app.test_client().post(
        bff.paths.backchannel, data="logout_token=x", content_type=FORM
    )
    assert response.status_code == 400


def test_the_bff_helpers_check_their_runner() -> None:
    _, bff = run(_bff_fixture())
    with pytest.raises(TypeError, match="LoopRunner"):
        bff_blueprint(bff, runner=object())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="LoopRunner"):
        bff_protect(bff, runner=object())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="LoopRunner"):
        bff_proxy(bff.proxy("http://upstream.example/v1"), runner=object())  # type: ignore[arg-type]


def test_every_view_refuses_a_request_it_cannot_read() -> None:
    server_ = run(_server())
    _, bff = run(_bff_fixture())
    app = _app()
    app.register_blueprint(authorization_server_blueprint(server_, authenticate_user=no_user))
    app.register_blueprint(bff_blueprint(bff))
    app.add_url_rule(
        "/api/<path:rest>",
        view_func=bff_proxy(bff.proxy("http://upstream.example/v1", strip_prefix="/api")),
    )

    @app.get("/me")
    @bff_protect(bff)
    def me() -> dict[str, Any]:
        return _who()

    @app.get("/rs")
    @protect(_rs())
    def rs_view() -> dict[str, Any]:
        return _who()

    client = app.test_client()
    odd = {"RAW_URI": "*"}
    assert client.get("/jwks", environ_overrides=odd).status_code == 400
    assert client.get("/auth/session", environ_overrides=odd).status_code == 400
    assert client.get("/api/x", environ_overrides=odd).status_code == 400
    assert client.get("/me", environ_overrides=odd).status_code == 400
    refused = client.get("/rs", environ_overrides=odd)
    assert refused.status_code == 400
    assert b"invalid_request" in refused.data
    big = client.post("/auth/session", data=b"x" * (bff.max_body_bytes + 1))
    assert big.status_code == 413


# Identity routes ------------------------------------------------------------------


def test_serves_the_identity_routes() -> None:
    from tests._identity_service import (  # noqa: PLC0415 - only this test needs it
        MemoryUserStore,
        service_without_floor,
        tokens_for,
    )
    from udibo.oauth2.identity.routes import IdentityRoutes  # noqa: PLC0415

    seen: list[object] = []

    async def signed_in(converted: Request, user: Any, action: Any) -> Response:
        seen.append(converted.extensions["flask.request"])
        return Response(
            status=200,
            headers=(("content-type", "application/json"),),
            body=json.dumps({"user": user.id, "action": action}).encode(),
        )

    service = service_without_floor(users=MemoryUserStore(), tokens=tokens_for())
    routes = IdentityRoutes(service, on_authenticated=signed_in, prefix="/auth", max_body_bytes=64)
    app = _app()
    app.register_blueprint(identity_blueprint(routes))
    client = app.test_client()
    body = json.dumps({"password": "hunter2hunter2", "email": "a@b.co"})
    signed = client.post("/auth/signup", data=body, content_type="application/json")
    assert signed.status_code == 200
    assert signed.json == {"user": "u1", "action": "signUp"}
    assert len(seen) == 1
    cross = client.post(
        "/auth/signin",
        data=body,
        content_type="application/json",
        headers={"sec-fetch-site": "cross-site"},
    )
    assert (cross.status_code, cross.json) == (403, {"error": "forbidden_origin"})
    foreign = client.post(
        "/auth/signin",
        data=body,
        content_type="application/json",
        headers={"origin": "https://evil.example"},
    )
    assert foreign.status_code == 403
    big = client.post(
        "/auth/signin", data=json.dumps({"pad": "a" * 100}), content_type="application/json"
    )
    assert (big.status_code, big.json) == (413, {"error": "invalid_request"})
    assert client.get("/auth/signup").status_code == 404
    assert client.post("/auth/email/verify").status_code == 404
    with pytest.raises(TypeError, match="LoopRunner"):
        identity_blueprint(routes, runner=object())  # type: ignore[arg-type]

"""Ported from the ``authorization response issuer (RFC 9207)`` cases of
``typescript/src/adapters/hono/bff/bff.test.ts``.

A discovery failure at ``/auth/login`` propagates from :meth:`Bff.handle`
for the application's error handler, as TypeScript's reaches Hono's, and
``Bff.asgi`` answers it as problem JSON, as Hono does; the tests check that
what is shown carries none of the endpoint's text.
"""

from __future__ import annotations

from typing import Any

import pytest
from ada_url import URL, URLSearchParams

from udibo.oauth2 import Client, User
from udibo.oauth2.bff import Bff, BffCallbackError
from udibo.oauth2.errors import InvalidRequestError, OAuth2Error
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    LocalAuthServerTransport,
)
from udibo.oauth2.transport import HttpLimits, TransportError

from ._bff import (
    CLIENT_SECRET,
    ISSUER,
    REDIRECT_URI,
    TEST_USER,
    App,
    Echo,
    Fixture,
    begin_login,
    body_json,
    build_fixture,
    call_asgi,
    cookie_value,
    header,
    jar,
)

OTHER_ISSUER = "https://evil.example"
UNCHECKED_ISSUER = "the authorization response issuer could not be checked"
SENTINEL = "sentinel-text-from-the-discovery-endpoint"


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


def issuer_bff(fixture: Fixture, **extra: Any) -> Bff:
    return fixture.make_bff(client=fixture.direct_client(endpoints=None, issuer=ISSUER), **extra)


def with_iss(callback_path: str, iss: str | None) -> str:
    url = URL(callback_path, ISSUER)
    params = URLSearchParams(url.search)
    params.delete("iss")
    if iss is not None:
        params.set("iss", iss)
    url.search = str(params)
    return url.pathname + url.search


async def test_opens_a_session_when_the_callback_names_the_issuer(fixture: Fixture) -> None:
    app = App(issuer_bff(fixture))
    begun = await begin_login(fixture, app)
    assert URLSearchParams(URL(begun.callback_path, ISSUER).search).get("iss") == ISSUER
    response = await app.request(begun.callback_path, cookies=begun.cookies)
    assert response.status == 302
    assert header(response, "location") == "/home"
    assert cookie_value(response, "oauth2_session")


async def test_refuses_another_issuer_without_redeeming_the_code(fixture: Fixture) -> None:
    app = App(issuer_bff(fixture))
    begun = await begin_login(fixture, app)
    refused = await app.request(with_iss(begun.callback_path, OTHER_ISSUER), cookies=begun.cookies)
    assert refused.status == 400
    body = body_json(refused)
    assert body["error"] == "invalid_request"
    assert "does not match" in body["error_description"]
    assert cookie_value(refused, "oauth2_session") is None
    genuine = await app.request(begun.callback_path, cookies=begun.cookies)
    assert genuine.status == 302
    assert cookie_value(genuine, "oauth2_session")


async def test_refuses_a_callback_without_iss_when_the_issuer_advertises_it(
    fixture: Fixture,
) -> None:
    app = App(issuer_bff(fixture))
    begun = await begin_login(fixture, app)
    response = await app.request(with_iss(begun.callback_path, None), cookies=begun.cookies)
    assert response.status == 400
    body = body_json(response)
    assert body["error"] == "invalid_request"
    assert "missing `iss`" in body["error_description"]


async def test_refuses_an_error_callback_naming_another_issuer(fixture: Fixture) -> None:
    response = await App(issuer_bff(fixture)).request(
        "/auth/callback?error=access_denied&state=x&iss=https%3A%2F%2Fevil.example"
    )
    assert response.status == 400
    assert body_json(response)["error"] == "invalid_request"


async def test_routes_an_issuer_refusal_through_on_callback_error(fixture: Fixture) -> None:
    seen: list[BffCallbackError] = []

    def on_error(_request: Request, error: BffCallbackError) -> Response:
        seen.append(error)
        return Response(status=302, headers=(("location", f"/sign-in?error={error.error}"),))

    app = App(issuer_bff(fixture, on_callback_error=on_error))
    begun = await begin_login(fixture, app)
    response = await app.request(with_iss(begun.callback_path, OTHER_ISSUER), cookies=begun.cookies)
    assert response.status == 302
    assert header(response, "location") == "/sign-in?error=invalid_request"
    assert [error.error for error in seen] == ["invalid_request"]
    assert "does not match" in seen[0].error_description
    assert isinstance(seen[0].cause, InvalidRequestError)


class StubTransport:
    def __init__(self, answer: Response | Exception) -> None:
        self.answer = answer

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def discovery_failing_app(fixture: Fixture, answer: Response | Exception) -> App:
    return App(
        fixture.make_bff(
            client=fixture.direct_client(
                endpoints=None, issuer=ISSUER, transport=StubTransport(answer)
            )
        )
    )


CALLBACK = "/auth/callback?code=abc&state=x&iss=http%3A%2F%2Flocalhost"
JSON = (("content-type", "application/json"),)


async def test_reports_a_discovery_failure_at_the_callback_as_server_error(
    fixture: Fixture,
) -> None:
    response = await discovery_failing_app(fixture, Response(status=503)).request(CALLBACK)
    assert response.status == 400
    assert body_json(response) == {"error": "server_error", "error_description": UNCHECKED_ISSUER}


async def test_keeps_the_discovery_endpoints_error_out_of_the_callback_response(
    fixture: Fixture,
) -> None:
    answer = Response(
        status=404,
        headers=JSON,
        body=b'{"error":"not_found","error_description":"' + SENTINEL.encode() + b'"}',
    )
    response = await discovery_failing_app(fixture, answer).request(CALLBACK)
    assert response.status == 400
    assert body_json(response) == {"error": "server_error", "error_description": UNCHECKED_ISSUER}
    assert SENTINEL.encode() not in response.body


async def test_keeps_the_discovery_endpoints_error_out_of_the_login_failure(
    fixture: Fixture,
) -> None:
    answer = Response(
        status=403,
        headers=JSON,
        body=b'{"error":"access_denied","error_description":"' + SENTINEL.encode() + b'"}',
    )
    with pytest.raises(OAuth2Error) as caught:
        await discovery_failing_app(fixture, answer).request("/auth/login?return_to=/dashboard")
    shown = caught.value.to_bytes()
    assert caught.value.status == 500
    assert b"server_error" in shown
    assert SENTINEL.encode() not in shown
    assert b"access_denied" not in shown


@pytest.mark.parametrize("wrapped", [False, True])
async def test_asgi_answers_the_login_failure_as_problem_json(
    fixture: Fixture, *, wrapped: bool
) -> None:
    answer = Response(
        status=403,
        headers=JSON,
        body=b'{"error":"access_denied","error_description":"' + SENTINEL.encode() + b'"}',
    )
    bff = discovery_failing_app(fixture, answer).bff
    asgi = bff.asgi(Echo()) if wrapped else bff.asgi()

    response = await call_asgi(
        asgi, Request(method="GET", url="http://localhost/auth/login?return_to=/dashboard")
    )

    assert response.status == 500
    assert response.header("content-type") == "application/problem+json"
    assert body_json(response)["error"] == "server_error"
    assert SENTINEL.encode() not in response.body
    assert not any(name == "set-cookie" for name, _ in response.headers)


async def test_reports_an_unreachable_discovery_endpoint_as_temporarily_unavailable(
    fixture: Fixture,
) -> None:
    response = await discovery_failing_app(fixture, TransportError("fetch failed")).request(
        CALLBACK
    )
    assert response.status == 400
    assert body_json(response) == {
        "error": "temporarily_unavailable",
        "error_description": UNCHECKED_ISSUER,
    }


async def test_reports_a_resolve_origin_failure_at_the_callback_as_server_error(
    fixture: Fixture,
) -> None:
    seen: list[BffCallbackError] = []
    failure = RuntimeError("no trusted origin")

    def resolve_origin(_request: Request) -> str:
        raise failure

    def on_error(_request: Request, error: BffCallbackError) -> Response:
        seen.append(error)
        return Response(status=400)

    app = App(fixture.make_bff(resolve_origin=resolve_origin, on_callback_error=on_error))
    response = await app.request("/auth/callback?code=abc&state=x")
    assert response.status == 400
    assert [error.error for error in seen] == ["server_error"]
    assert seen[0].error_description == UNCHECKED_ISSUER
    assert seen[0].cause is failure


async def test_accepts_the_issuer_of_the_origin_resolve_origin_retargeted(
    fixture: Fixture,
) -> None:
    preview = "http://preview.localhost"
    preview_client = Client(
        id="preview-bff",
        grants=("authorization_code",),
        redirect_uris=(REDIRECT_URI, f"{preview}/auth/callback"),
    )
    services = fixture.services
    await services.client_service.add(preview_client, CLIENT_SECRET, TEST_USER.id)

    def resolve(request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(
            services=services.services(), issuer=URL(request.url).origin
        )

    per_origin: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(
            authorization_code=AuthorizationCodeGrant(clock=services.clock)
        ),
        clock=services.clock,
    )
    fixture.server = per_origin
    app = App(
        fixture.make_bff(
            client=fixture.direct_client(
                client_id="preview-bff",
                endpoints=None,
                issuer=ISSUER,
                transport=LocalAuthServerTransport(per_origin),
            ),
            resolve_origin=lambda _request: preview,  # pyright: ignore[reportUnknownLambdaType]
        )
    )
    login = await app.request(f"{preview}/auth/login")
    callback = await fixture.authorize(header(login, "location") or "")
    assert URLSearchParams(URL(callback).search).get("iss") == preview
    response = await app.request(callback, cookies=jar(login))
    assert response.status == 302
    assert header(response, "location") == "/home"
    assert cookie_value(response, "oauth2_session")

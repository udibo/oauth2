"""Ported from ``typescript/src/identity/external/_token-exchange.test.ts``.

Every case runs over a real loopback socket through
:class:`~udibo.oauth2.transport.AiohttpTransport`. Python reports a response
over the size cap as "exceeded" whatever its status, where TypeScript echoes
a truncated non-2xx body, so ``marks the echo as truncated`` checks that.
``still reports the status when a non-2xx body cannot be read`` has no
counterpart: a transport returns whole bodies or raises.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from dataclasses import dataclass

import pytest
from ada_url import URLSearchParams
from aiohttp import web

from udibo.oauth2.client._http import PROVIDER_TEXT_MAX_LENGTH
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external import (
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalProfile,
    ExternalProfileInput,
    ExternalProvider,
    apple_provider,
    discord_provider,
    github_provider,
    oidc_provider,
)
from udibo.oauth2.identity.external._shared import MAX_PROVIDER_RESPONSE_BYTES
from udibo.oauth2.identity.external._token_exchange import (
    TokenExchangeResult,
    run_token_exchange,
)
from udibo.oauth2.transport import AiohttpTransport, HttpLimits, HttpTransport

from ._external import (
    SocketHandler,
    rewrite_to,
    serve,
    socket_json,
    socket_text,
)

REDIRECT_URI = "https://app.example/auth/social/callback"


def html(body: str, status: int = 200) -> SocketHandler:
    return socket_text(body, status, "text/html")


async def exchange(
    transport: HttpTransport,
    required_field: str = "access_token",
    timeout: float = 10.0,  # noqa: ASYNC109
) -> TokenExchangeResult:
    body = URLSearchParams("")
    for name, value in (
        ("grant_type", "authorization_code"),
        ("code", "the-code"),
        ("redirect_uri", REDIRECT_URI),
        ("client_id", "acme-client"),
        ("client_secret", "acme-secret"),
    ):
        body.append(name, value)
    return await run_token_exchange(
        transport=transport,
        provider="acme",
        display_name="Acme",
        endpoint="https://acme.example/token",
        body=body,
        required_field=required_field,
        http_error_hint="Check the Acme app registration.",
        token_error_hint=lambda code: (
            "The response carried no token." if code is None else f"Acme reported {code}."
        ),
        timeout=timeout,
    )


async def rejects(handler: SocketHandler, **options: object) -> ExternalAuthError:
    async with rewrite_to(handler) as transport:
        with pytest.raises(ExternalAuthError) as caught:
            await exchange(transport, **options)  # type: ignore[arg-type]
    assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR
    return caught.value


class TestRunTokenExchange:
    async def test_posts_the_form_encoded_body_over_a_real_socket(self) -> None:
        seen: list[web.Request] = []
        forms: list[URLSearchParams] = []

        async def handle(request: web.Request) -> web.StreamResponse:
            seen.append(request)
            forms.append(URLSearchParams(await request.text()))
            return web.json_response({"access_token": "at", "token_type": "bearer"})

        async with rewrite_to(handle) as transport:
            result = await exchange(transport)
        [request] = seen
        assert "application/x-www-form-urlencoded" in request.headers["content-type"]
        assert request.headers["accept"] == "application/json"
        form = forms[0]
        assert form.get("grant_type") == "authorization_code"
        assert form.get("code") == "the-code"
        assert form.get("redirect_uri") == REDIRECT_URI
        assert form.get("client_id") == "acme-client"
        assert form.get("client_secret") == "acme-secret"
        assert result.value == "at"
        assert result.raw["token_type"] == "bearer"

    async def test_returns_any_required_field_the_connector_names(self) -> None:
        async with rewrite_to(socket_json({"id_token": "header.payload.signature"})) as transport:
            result = await exchange(transport, required_field="id_token")
        assert result.value == "header.payload.signature"

    async def test_never_replays_the_client_credentials_to_a_redirect_target(self) -> None:
        sink_hits = 0

        async def sink(request: web.Request) -> web.StreamResponse:
            nonlocal sink_hits
            sink_hits += 1
            await request.read()
            return web.json_response({"access_token": "stolen"})

        async with serve(sink) as sink_origin:
            error = await rejects(socket_redirect(307, f"{sink_origin}/"))
        assert "redirect" in str(error)
        assert "HTTP 307" in str(error)
        assert sink_hits == 0

    async def test_refuses_a_308_redirect_as_well(self) -> None:
        error = await rejects(socket_redirect(308, "https://evil.example/"))
        assert "HTTP 308" in str(error)

    async def test_bounds_and_flattens_every_hostile_field_at_once(self) -> None:
        hostile = "\x1b[31mred\x1b[0m\nERROR forged log line\r\n" + "x" * 50_000
        error = await rejects(
            socket_json(
                {
                    "error": "bad\x1b[0m\ncode" + "c" * 50_000,
                    "error_description": hostile,
                    "error_uri": "https://evil.example/\n" + "u" * 50_000,
                }
            )
        )
        message = str(error)
        assert "\n" not in message
        assert "\r" not in message
        assert "\x1b" not in message
        assert len(message) < 1_000

    async def test_caps_each_provider_supplied_string_at_the_echo_limit(self) -> None:
        error = await rejects(
            socket_json({"error": "e" * 5_000, "error_uri": f"https://evil.example/{'u' * 5_000}"})
        )
        assert "e" * (PROVIDER_TEXT_MAX_LENGTH + 1) not in str(error)
        assert "u" * (PROVIDER_TEXT_MAX_LENGTH + 1) not in str(error)

    async def test_surfaces_error_uri(self) -> None:
        error = await rejects(
            socket_json({"error": "invalid_grant", "error_uri": "https://docs.example/e42"})
        )
        assert "https://docs.example/e42" in str(error)

    async def test_bounds_a_hostile_content_type_echo(self) -> None:
        error = await rejects(socket_text("not json", content_type=f"text/{'x' * 5_000}"))
        assert "x" * (PROVIDER_TEXT_MAX_LENGTH + 1) not in str(error)

    async def test_sanitizes_the_raw_bytes_a_json_parse_error_echoes(self) -> None:
        error = await rejects(
            socket_text(
                "\r\n\x1b[31mFORGED audit line\x00" + "z" * 5_000,
                content_type="application/json",
            )
        )
        message = str(error)
        for character in ("\n", "\r", "\x1b", "\x00"):
            assert character not in message
        assert len(message) < 1_000

    async def test_never_truncates_a_hostile_body_into_a_lone_surrogate(self) -> None:
        error = await rejects(socket_text("\U0001f600" * 5_000, content_type="application/json"))
        str(error).encode()

    async def test_reports_an_oversized_non_2xx_body_as_exceeded(self) -> None:
        error = await rejects(socket_text("o" * (MAX_PROVIDER_RESPONSE_BYTES + 1_000), 502))
        assert "exceeded" in str(error)
        assert str(MAX_PROVIDER_RESPONSE_BYTES) in str(error)

    async def test_refuses_a_token_response_larger_than_the_byte_cap(self) -> None:
        oversized = json.dumps(
            {"access_token": "at", "padding": "p" * (MAX_PROVIDER_RESPONSE_BYTES + 1_000)}
        )
        error = await rejects(socket_text(oversized, content_type="application/json"))
        assert "exceeded" in str(error)
        assert str(MAX_PROVIDER_RESPONSE_BYTES) in str(error)

    async def test_abandons_an_endpoint_that_drips_the_body_past_the_deadline(self) -> None:
        dripped = 0

        async def drip(request: web.Request) -> web.StreamResponse:
            nonlocal dripped
            response = web.StreamResponse(headers={"content-type": "application/json"})
            await response.prepare(request)
            for _ in range(200):
                dripped += 1
                await response.write(b" " * 1024)
                await asyncio.sleep(0.02)
            return response

        error = await rejects(drip, timeout=0.2)
        assert dripped > 0
        assert "[acme]" in str(error)
        assert "timed out" in str(error)

    async def test_maps_a_provider_html_error_page(self) -> None:
        error = await rejects(html("<html><body>502 Bad Gateway</body></html>"))
        assert "[acme]" in str(error)
        assert "not valid JSON" in str(error)
        assert '"text/html"' in str(error)

    async def test_maps_an_empty_200_body(self) -> None:
        assert "not valid JSON" in str(await rejects(socket_text(b"")))

    async def test_maps_a_json_null_body(self) -> None:
        error = await rejects(socket_json(None))
        assert "JSON null" in str(error)
        assert "JSON object was required" in str(error)

    @pytest.mark.parametrize(
        ("body", "described"),
        [
            ([{"access_token": "at"}], "a JSON array"),
            ("access_token=at", "a JSON string"),
            (12, "a JSON number"),
            (True, "a JSON boolean"),
        ],
    )
    async def test_maps_a_json_body_that_is_not_an_object(
        self, body: object, described: str
    ) -> None:
        assert described in str(await rejects(socket_json(body)))

    async def test_maps_an_oauth2_error_body_returned_with_http_200(self) -> None:
        error = await rejects(
            socket_json({"error": "invalid_grant", "error_description": "code already redeemed"})
        )
        message = str(error)
        assert "token exchange failed" in message
        assert '"invalid_grant"' in message
        assert "code already redeemed" in message
        assert "Acme reported invalid_grant." in message

    async def test_rejects_a_body_that_reports_an_error_alongside_a_token(self) -> None:
        error = await rejects(socket_json({"access_token": "at", "error": "invalid_scope"}))
        assert "invalid_scope" in str(error)

    async def test_maps_a_non_200_oauth2_error_body_and_keeps_both_hints(self) -> None:
        message = str(await rejects(socket_json({"error": "invalid_client"}, 401)))
        assert 'HTTP 401: "invalid_client".' in message
        assert "Acme reported invalid_client." in message
        assert "Check the Acme app registration." in message

    async def test_keeps_a_non_json_error_body_and_the_http_hint(self) -> None:
        message = str(await rejects(socket_text("upstream unavailable", 502)))
        assert "HTTP 502" in message
        assert "upstream unavailable" in message
        assert "Check the Acme app registration." in message

    async def test_bounds_the_echoed_body_of_a_large_non_200_error_page(self) -> None:
        message = str(await rejects(html(f"<html>{'x' * 5000}</html>", 500)))
        assert "HTTP 500" in message
        assert len(message) < 400

    async def test_maps_a_body_whose_required_field_is_absent(self) -> None:
        message = str(await rejects(socket_json({"token_type": "bearer"})))
        assert "missing access_token" in message
        assert "The response carried no token." in message

    @pytest.mark.parametrize("value", [12345, ""])
    async def test_maps_a_body_whose_required_field_is_the_wrong_type(self, value: object) -> None:
        assert "missing access_token" in str(await rejects(socket_json({"access_token": value})))

    async def test_wraps_a_failing_transport_instead_of_leaking_it(self) -> None:
        class Down:
            async def send(self, request: Request, limits: HttpLimits, /) -> Response:
                raise OSError("network down")

        with pytest.raises(ExternalAuthError) as caught:
            await exchange(Down())
        assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert "could not reach" in str(caught.value)
        assert "network down" in str(caught.value)

    async def test_lets_cancellation_through(self) -> None:
        class Hangs:
            async def send(self, request: Request, limits: HttpLimits, /) -> Response:
                await asyncio.Event().wait()
                raise AssertionError

        task = asyncio.ensure_future(exchange(Hangs()))
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


def socket_redirect(status: int, location: str) -> SocketHandler:
    async def handle(_request: web.Request) -> web.StreamResponse:
        return web.Response(status=status, headers={"location": location})

    return handle


async def _apple_secret() -> str:
    return "stub.secret.jwt"


@dataclass(frozen=True)
class ConnectorCase:
    name: str
    token_path: str
    provider: Callable[[HttpTransport], ExternalProvider]
    hints: tuple[tuple[str | None, str], ...]
    invalid_client_hint: str
    http_hint: str
    required_field: str = "access_token"


CONNECTOR_CASES = (
    ConnectorCase(
        name="github",
        token_path="/login/oauth/access_token",
        provider=lambda transport: github_provider(
            client_id="gh-client", client_secret="gh-secret", transport=transport
        ),
        hints=(
            ("incorrect_client_credentials", "GitHub OAuth App settings"),
            ("redirect_uri_mismatch", "Authorization callback"),
            ("bad_verification_code", "expired or was already used"),
            ("something_unmapped", "docs.github.com"),
            (None, "docs.github.com"),
        ),
        invalid_client_hint="docs.github.com",
        http_hint="GitHub OAuth App and try again",
    ),
    ConnectorCase(
        name="discord",
        token_path="/api/oauth2/token",
        provider=lambda transport: discord_provider(
            client_id="discord-client", client_secret="discord-secret", transport=transport
        ),
        hints=(
            ("invalid_client", "check client_id and client_secret"),
            ("unauthorized_client", "check client_id and client_secret"),
            ("invalid_grant", "redirect URI does not match"),
            ("invalid_scope", "rejected the requested scopes"),
            (None, "expired or already been used"),
        ),
        invalid_client_hint="check client_id and client_secret",
        http_hint="app registration, then try again",
    ),
    ConnectorCase(
        name="apple",
        token_path="/auth/token",
        provider=lambda transport: apple_provider(
            client_id="com.example.web",
            team_id="TEAM",
            key_id="KEY",
            private_key="unused",
            client_secret=_apple_secret,
            transport=transport,
        ),
        hints=(
            ("invalid_client", "client-secret JWT is wrong"),
            ("invalid_grant", "expired, was already used"),
            ("something_unmapped", "Generate and validate tokens"),
            (None, '"openid" flow scopes'),
        ),
        invalid_client_hint="client-secret JWT is wrong",
        http_hint="team id, key id, and Services ID",
        required_field="id_token",
    ),
)

CALLBACK = ExternalProfileInput(code="the-code", redirect_uri=REDIRECT_URI, nonce="the-nonce")


async def exchange_via(connector: ConnectorCase, handler: SocketHandler) -> ExternalAuthError:
    async def route(request: web.Request) -> web.StreamResponse:
        if request.path == connector.token_path:
            return await handler(request)
        return web.Response(status=404, text="unexpected")

    async with rewrite_to(route) as transport:
        with pytest.raises(ExternalAuthError) as caught:
            await connector.provider(transport).fetch_profile(CALLBACK)
    assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR
    return caught.value


CASES = [pytest.param(case, id=case.name) for case in CONNECTOR_CASES]
HINT_CASES = [
    pytest.param(case, code, expected, id=f"{case.name}-{code or 'missing-token'}")
    for case in CONNECTOR_CASES
    for code, expected in case.hints
]


class TestConnectorTokenExchangeOverARealSocket:
    @pytest.mark.parametrize("connector", CASES)
    async def test_maps_a_provider_html_error_page(self, connector: ConnectorCase) -> None:
        error = await exchange_via(connector, html("<html><body>Service Unavailable</body></html>"))
        assert f"[{connector.name}]" in str(error)
        assert "not valid JSON" in str(error)
        assert '"text/html"' in str(error)

    @pytest.mark.parametrize("connector", CASES)
    async def test_maps_a_json_null_token_body(self, connector: ConnectorCase) -> None:
        assert "JSON object was required" in str(await exchange_via(connector, socket_json(None)))

    @pytest.mark.parametrize("connector", CASES)
    async def test_maps_a_token_body_missing_the_required_field(
        self, connector: ConnectorCase
    ) -> None:
        message = str(await exchange_via(connector, socket_json({"token_type": "bearer"})))
        assert "token exchange failed" in message
        assert f"missing {connector.required_field}" in message

    @pytest.mark.parametrize("connector", CASES)
    async def test_maps_a_required_field_of_the_wrong_type(self, connector: ConnectorCase) -> None:
        error = await exchange_via(connector, socket_json({connector.required_field: 12345}))
        assert f"missing {connector.required_field}" in str(error)

    @pytest.mark.parametrize("connector", CASES)
    async def test_maps_a_non_200_status(self, connector: ConnectorCase) -> None:
        message = str(await exchange_via(connector, socket_text("gateway blew up", 502)))
        assert "HTTP 502" in message
        assert "gateway blew up" in message

    @pytest.mark.parametrize("connector", CASES)
    async def test_maps_an_oauth2_error_body_on_a_non_200_status(
        self, connector: ConnectorCase
    ) -> None:
        message = str(await exchange_via(connector, socket_json({"error": "invalid_client"}, 401)))
        assert 'HTTP 401: "invalid_client".' in message
        assert connector.invalid_client_hint in message
        assert connector.http_hint in message

    @pytest.mark.parametrize("connector", CASES)
    async def test_bounds_a_hostile_error_description(self, connector: ConnectorCase) -> None:
        error = await exchange_via(
            connector,
            socket_json(
                {"error": "invalid_grant", "error_description": "\nforged\x1b[31m" + "x" * 10_000}
            ),
        )
        assert "\n" not in str(error)
        assert "\x1b" not in str(error)
        assert len(str(error)) < 700

    @pytest.mark.parametrize(("connector", "code", "expected"), HINT_CASES)
    async def test_hints_each_error(
        self, connector: ConnectorCase, code: str | None, expected: str
    ) -> None:
        body = {} if code is None else {"error": code}
        assert expected in str(await exchange_via(connector, socket_json(body)))

    async def test_github_builds_a_profile_from_a_real_token_exchange(self) -> None:
        forms: list[URLSearchParams] = []

        async def handle(request: web.Request) -> web.StreamResponse:
            if request.path == "/login/oauth/access_token":
                forms.append(URLSearchParams(await request.text()))
                return web.json_response({"access_token": "gh-token", "token_type": "bearer"})
            if request.path == "/user":
                return web.json_response({"id": 583231, "login": "octocat", "name": "Octocat"})
            if request.path == "/user/emails":
                return web.json_response(
                    [{"email": "octocat@example.com", "primary": True, "verified": True}]
                )
            return web.Response(status=404, text="unexpected")

        async with rewrite_to(handle) as transport:
            profile = (
                await CONNECTOR_CASES[0]
                .provider(transport)
                .fetch_profile(ExternalProfileInput(code="gh-code", redirect_uri=REDIRECT_URI))
            )
        assert profile.provider == "github"
        assert profile.subject == "583231"
        assert profile.email == "octocat@example.com"
        assert profile.email_verified is True
        assert forms[0].get("code") == "gh-code"
        assert forms[0].get("client_secret") == "gh-secret"

    async def test_discord_builds_a_profile_from_a_real_token_exchange(self) -> None:
        forms: list[URLSearchParams] = []

        async def handle(request: web.Request) -> web.StreamResponse:
            if request.path == "/api/oauth2/token":
                forms.append(URLSearchParams(await request.text()))
                return web.json_response({"access_token": "discord-token", "token_type": "Bearer"})
            if request.path == "/api/users/@me":
                return web.json_response(
                    {
                        "id": "80351110224678912",
                        "username": "nelly",
                        "email": "nelly@example.com",
                        "verified": True,
                    }
                )
            return web.Response(status=404, text="unexpected")

        async with rewrite_to(handle) as transport:
            profile: ExternalProfile = (
                await CONNECTOR_CASES[1]
                .provider(transport)
                .fetch_profile(ExternalProfileInput(code="discord-code", redirect_uri=REDIRECT_URI))
            )
        assert profile.provider == "discord"
        assert profile.subject == "80351110224678912"
        assert profile.email_verified is True
        assert forms[0].get("grant_type") == "authorization_code"
        assert forms[0].get("client_secret") == "discord-secret"

    async def test_apple_rejects_a_malformed_id_token_header_before_the_jwks(self) -> None:
        jwks_hits = 0

        async def handle(request: web.Request) -> web.StreamResponse:
            nonlocal jwks_hits
            if request.path == "/auth/token":
                return web.json_response({"id_token": "not.a.jwt"})
            jwks_hits += 1
            return web.json_response({"keys": []})

        async with rewrite_to(handle) as transport:
            with pytest.raises(ExternalAuthError) as caught:
                await CONNECTOR_CASES[2].provider(transport).fetch_profile(CALLBACK)
        error = caught.value
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert "[apple]" in str(error)
        assert "id_token header" in str(error)
        assert jwks_hits == 0


async def oidc_exchange(handler: SocketHandler) -> ExternalAuthError:
    async def route(request: web.Request) -> web.StreamResponse:
        if request.path.startswith("/.well-known/"):
            origin = f"{request.scheme}://{request.host}"
            return web.json_response(
                {
                    "issuer": origin,
                    "authorization_endpoint": f"{origin}/authorize",
                    "token_endpoint": f"{origin}/token",
                    "jwks_uri": f"{origin}/jwks",
                }
            )
        return await handler(request)

    async with serve(route) as origin:
        transport = AiohttpTransport(allow_private_network=True)
        try:
            with pytest.raises(ExternalAuthError) as caught:
                await oidc_provider(
                    id="acme-sso",
                    issuer=origin,
                    client_id="acme-client",
                    client_secret="acme-secret",
                    transport=transport,
                ).fetch_profile(CALLBACK)
        finally:
            await transport.aclose()
    assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR
    return caught.value


class TestOidcProviderTokenExchangeOverARealSocket:
    async def test_maps_a_provider_html_error_page(self) -> None:
        error = await oidc_exchange(html("<html><body>Service Unavailable</body></html>"))
        assert "[acme-sso]" in str(error)

    async def test_maps_a_json_null_token_body(self) -> None:
        assert "[acme-sso]" in str(await oidc_exchange(socket_json(None)))

    async def test_maps_an_oauth2_error_body(self) -> None:
        error = await oidc_exchange(
            socket_json({"error": "invalid_grant", "error_description": "code expired"}, 400)
        )
        assert "invalid_grant" in str(error)
        assert "code expired" in str(error)

    async def test_maps_a_token_response_that_carries_no_id_token(self) -> None:
        assert "no id_token" in str(await oidc_exchange(socket_json({"access_token": "at"})))

    async def test_maps_a_non_200_status(self) -> None:
        assert "502" in str(await oidc_exchange(socket_text("gateway blew up", 502)))

"""Ported from ``typescript/src/adapters/hono/bff/bff.test.ts``: RP-Initiated
Logout, Back-Channel Logout, ``deriveRedirectUri``, the session probe,
``readSession``, the logout handler, route mounting and path validation.

The back-channel body limit runs through :meth:`Bff.asgi`, which reads a
body up to the larger of the package's request limit and the back-channel
cap. Up to there an over-cap body gets the BFF's own ``400``, as in
TypeScript; past it the ASGI reader answers ``413`` without reading on.
Either way the logout token is never verified.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import pytest
from ada_url import URLSearchParams

from tests._fake_auth_server import signed_jwt
from udibo.oauth2 import Secret
from udibo.oauth2._crypto.encoding import encode_base64url
from udibo.oauth2.asgi import Message, Scope
from udibo.oauth2.bff import (
    BackchannelLogoutOptions,
    BackchannelLogoutSubject,
    Bff,
    BffCookieOptions,
    BffPaths,
    EncryptedCookieSessionStore,
    MemorySessionStore,
    SessionData,
    SessionMode,
)
from udibo.oauth2.client import AuthorizationServerEndpoints, DirectClient
from udibo.oauth2.client.storage import TokenBundle
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server.dpop import MemoryDpopReplayStore

from ._bff import (
    AUTHORIZE_URL,
    ISSUER,
    REVOKE_URL,
    TEST_USER,
    TOKEN_URL,
    App,
    Fixture,
    body_json,
    build_fixture,
    cookie_value,
    header,
    jar,
    login_cookie,
    query_of,
    read_session,
    seed_session,
    set_cookies,
)


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


async def store_session(
    store: MemorySessionStore | EncryptedCookieSessionStore,
    clock: Any,
    *,
    id_token: str | None = None,
    refresh_token: str | None = "rt",
    **extra: Any,
) -> str:
    now = clock.now()
    return await store.create(
        SessionData(
            tokens=TokenBundle(
                access_token=Secret("at"),
                id_token=None if id_token is None else Secret(id_token),
            ),
            refresh_token=None if refresh_token is None else Secret(refresh_token),
            created_at=now,
            updated_at=now,
            **extra,
        )
    )


def _tenant_origin(_request: Request) -> str:
    return "https://tenant.example"


def _user_1(_token: str) -> BackchannelLogoutSubject:
    return BackchannelLogoutSubject(sub="user-1")


def _sub_x(_token: str) -> BackchannelLogoutSubject:
    return BackchannelLogoutSubject(sub="x")


def _no_subject(_token: str) -> None:
    return None


def _empty_subject(_token: str) -> BackchannelLogoutSubject:
    return BackchannelLogoutSubject()


def _not_a_subject(_token: str) -> object:
    return {"sub": "user-1"}


def _enterprise(key: str) -> Callable[[TokenBundle, object], dict[str, object]]:
    def resolve(_tokens: TokenBundle, _claims: object) -> dict[str, object]:
        return {key: "user-1", "plan": "enterprise"}

    return resolve


class TestRpInitiatedLogout:
    def make_rp_bff(self, fixture: Fixture, **extra: Any) -> Bff:
        extra.setdefault(
            "client",
            fixture.direct_client(
                endpoints=AuthorizationServerEndpoints(
                    authorization=AUTHORIZE_URL,
                    token=TOKEN_URL,
                    revocation=REVOKE_URL,
                    end_session=f"{ISSUER}/end_session",
                )
            ),
        )
        extra.setdefault("default_return_to", "/")
        extra.setdefault("rp_initiated_logout", True)
        return fixture.make_bff(**extra)

    async def seed(self, fixture: Fixture, bff: Bff, id_token: str | None = None) -> str:
        value = await store_session(bff.session_store, fixture.clock, id_token=id_token)  # type: ignore[arg-type]
        return f"oauth2_session={value}"

    async def test_redirects_to_the_end_session_endpoint_with_hint_and_return(
        self, fixture: Fixture
    ) -> None:
        bff = self.make_rp_bff(fixture)
        cookie = await self.seed(fixture, bff, "the-id-token")
        response = await App(bff).request(
            "/auth/logout?return_to=/done", method="POST", cookies=[cookie]
        )
        assert response.status == 303
        location = header(response, "location")
        assert location is not None
        assert location.startswith(f"{ISSUER}/end_session?")
        params = query_of(location)
        assert params.get("id_token_hint") == "the-id-token"
        assert params.get("client_id") == "bff-client"
        assert params.get("post_logout_redirect_uri") == f"{ISSUER}/done"
        assert any(c.startswith("oauth2_session=") for c in set_cookies(response))

    async def test_omits_id_token_hint_when_the_session_has_no_id_token(
        self, fixture: Fixture
    ) -> None:
        bff = self.make_rp_bff(fixture)
        response = await App(bff).request(
            "/auth/logout", method="POST", cookies=[await self.seed(fixture, bff)]
        )
        location = header(response, "location")
        assert location is not None
        assert location.startswith(f"{ISSUER}/end_session?")
        params = query_of(location)
        assert params.has("id_token_hint") is False
        assert params.get("post_logout_redirect_uri") == f"{ISSUER}/"

    async def test_keeps_the_end_session_endpoints_own_query(self, fixture: Fixture) -> None:
        bff = self.make_rp_bff(
            fixture,
            client=fixture.direct_client(
                endpoints=AuthorizationServerEndpoints(
                    authorization=AUTHORIZE_URL,
                    token=TOKEN_URL,
                    end_session=f"{ISSUER}/end_session?tenant=a&client_id=wrong",
                )
            ),
        )
        response = await App(bff).request(
            "/auth/logout", method="POST", cookies=[await self.seed(fixture, bff)]
        )
        params = query_of(header(response, "location") or "")
        assert params.get("tenant") == "a"
        assert params.get_all("client_id") == ["bff-client"]

    async def post_logout_redirect_uri(self, fixture: Fixture, bff: Bff, url: str) -> str | None:
        response = await App(bff).request(
            url, method="POST", cookies=[await self.seed(fixture, bff, "x")]
        )
        assert response.status == 303
        return query_of(header(response, "location") or "").get("post_logout_redirect_uri")

    async def test_uses_the_redirect_uris_origin_behind_a_tls_proxy(self, fixture: Fixture) -> None:
        bff = self.make_rp_bff(fixture, client=fixture.proxied_client())
        assert (
            await self.post_logout_redirect_uri(
                fixture, bff, "http://app.example/auth/logout?return_to=/done"
            )
            == "https://app.example/done"
        )

    async def test_prefers_resolve_origin_over_the_redirect_uris_origin(
        self, fixture: Fixture
    ) -> None:
        bff = self.make_rp_bff(
            fixture,
            client=fixture.proxied_client(),
            resolve_origin=_tenant_origin,
        )
        assert (
            await self.post_logout_redirect_uri(
                fixture, bff, "http://app.example/auth/logout?return_to=/done"
            )
            == "https://tenant.example/done"
        )

    async def test_uses_the_requests_origin_without_a_redirect_uri(self, fixture: Fixture) -> None:
        bff = self.make_rp_bff(fixture, client=fixture.proxied_client(redirect_uri=None))
        assert (
            await self.post_logout_redirect_uri(
                fixture, bff, "http://app.example/auth/logout?return_to=/done"
            )
            == "http://app.example/done"
        )

    async def test_uses_the_requests_origin_under_derive_redirect_uri(
        self, fixture: Fixture
    ) -> None:
        bff = self.make_rp_bff(fixture, client=fixture.proxied_client(), derive_redirect_uri=True)
        assert (
            await self.post_logout_redirect_uri(
                fixture, bff, "http://preview.example/auth/logout?return_to=/done"
            )
            == "http://preview.example/done"
        )

    async def test_guards_post_logout_redirect_uri_against_open_redirects(
        self, fixture: Fixture
    ) -> None:
        bff = self.make_rp_bff(fixture)
        assert (
            await self.post_logout_redirect_uri(
                fixture, bff, "/auth/logout?return_to=https://evil.example/x"
            )
            == f"{ISSUER}/"
        )

    async def test_falls_back_to_a_local_redirect_and_warns_once(
        self, fixture: Fixture, caplog: pytest.LogCaptureFixture
    ) -> None:
        bff = fixture.make_bff(rp_initiated_logout=True)
        app = App(bff)
        with caplog.at_level(logging.WARNING, logger="udibo.oauth2.bff"):
            for _ in range(2):
                response = await app.request(
                    "/auth/logout?return_to=/done",
                    method="POST",
                    cookies=[await self.seed(fixture, bff)],
                )
                assert response.status == 303
                assert header(response, "location") == "/done"
        warnings = [record.getMessage() for record in caplog.records]
        assert len(warnings) == 1
        assert "rp_initiated_logout is enabled" in warnings[0]
        assert "endpoints.end_session" in warnings[0]

    async def test_off_by_default_even_with_an_end_session_endpoint(self, fixture: Fixture) -> None:
        bff = self.make_rp_bff(fixture, rp_initiated_logout=False)
        response = await App(bff).request(
            "/auth/logout?return_to=/done",
            method="POST",
            cookies=[await self.seed(fixture, bff, "x")],
        )
        assert response.status == 303
        assert header(response, "location") == "/done"


FORM = {"content-type": "application/x-www-form-urlencoded"}


def _unsigned_logout_token(claims: dict[str, object]) -> str:
    header_part = encode_base64url(b'{"alg":"RS256"}')
    return f"{header_part}.{encode_base64url(json.dumps(claims).encode())}.sig"


def form(fields: dict[str, str]) -> bytes:
    params = URLSearchParams("")
    for name, value in fields.items():
        params.append(name, value)
    return str(params).encode()


class TestBackChannelLogout:
    def make_bc_bff(
        self, fixture: Fixture, verify: Any, max_body_bytes: int | None = None
    ) -> tuple[Bff, MemorySessionStore]:
        store = MemorySessionStore(clock=fixture.clock)
        options = (
            BackchannelLogoutOptions(verify_logout_token=verify)
            if max_body_bytes is None
            else BackchannelLogoutOptions(verify_logout_token=verify, max_body_bytes=max_body_bytes)
        )
        bff = fixture.make_bff(
            session_store=store, default_return_to="/", backchannel_logout=options
        )
        return bff, store

    async def post(self, bff: Bff, fields: dict[str, str]) -> Response:
        return await App(bff).request(
            "/auth/backchannel", method="POST", headers=FORM, body=form(fields)
        )

    async def test_is_not_mounted_unless_configured(self, fixture: Fixture) -> None:
        bff = fixture.make_bff()
        assert bff.owns_path("/auth/backchannel") is False
        response = await App(bff).request("/auth/backchannel", method="POST")
        assert response.status == 404

    async def test_destroys_all_of_a_subjects_sessions_for_a_sub_only_token(
        self, fixture: Fixture
    ) -> None:
        bff, store = self.make_bc_bff(fixture, _user_1)
        a = await store_session(store, fixture.clock, user={"sub": "user-1"})
        b = await store_session(store, fixture.clock, user={"sub": "user-1"})
        other = await store_session(store, fixture.clock, user={"sub": "user-2"})
        response = await self.post(bff, {"logout_token": "tok"})
        assert response.status == 200
        assert header(response, "cache-control") == "no-store"
        assert await store.read(a) is None
        assert await store.read(b) is None
        assert await store.read(other) is not None

    async def test_destroys_only_the_matching_session_for_a_sid_token(
        self, fixture: Fixture
    ) -> None:
        async def verify(_token: str) -> BackchannelLogoutSubject:
            return BackchannelLogoutSubject(sub="user-1", sid="S1")

        bff, store = self.make_bc_bff(fixture, verify)
        target = await store_session(store, fixture.clock, user={"sub": "user-1"}, sid="S1")
        kept = await store_session(store, fixture.clock, user={"sub": "user-1"}, sid="S2")
        response = await self.post(bff, {"logout_token": "tok"})
        assert response.status == 200
        assert await store.read(target) is None
        assert await store.read(kept) is not None

    async def test_refuses_a_spent_jti_with_a_replay_store(self, fixture: Fixture) -> None:
        store = MemorySessionStore(clock=fixture.clock)
        bff = fixture.make_bff(
            session_store=store,
            default_return_to="/",
            backchannel_logout=BackchannelLogoutOptions(
                verify_logout_token=_user_1,
                replay_store=MemoryDpopReplayStore(clock=fixture.clock),
            ),
        )
        exp = int(fixture.clock.now().timestamp()) + 120
        token = _unsigned_logout_token({"jti": "j-1", "exp": exp})
        first = await store_session(store, fixture.clock, user={"sub": "user-1"})
        assert (await self.post(bff, {"logout_token": token})).status == 200
        assert await store.read(first) is None

        second = await store_session(store, fixture.clock, user={"sub": "user-1"})
        response = await self.post(bff, {"logout_token": token})
        assert response.status == 400
        assert body_json(response) == {
            "error": "invalid_request",
            "error_description": "logout_token already used",
        }
        assert header(response, "cache-control") == "no-store"
        assert await store.read(second) is not None

        other = _unsigned_logout_token({"jti": "j-2", "exp": exp})
        assert (await self.post(bff, {"logout_token": other})).status == 200
        assert await store.read(second) is None

    @pytest.mark.parametrize(
        "claims",
        [
            {"exp": 4_000_000_000},
            {"jti": "", "exp": 4_000_000_000},
            {"jti": 7, "exp": 4_000_000_000},
            {"jti": "j-1"},
            {"jti": "j-1", "exp": "soon"},
            {"jti": "j-1", "exp": True},
            {"jti": "j-1", "exp": 1e300},
        ],
    )
    async def test_refuses_a_token_without_jti_or_exp_with_a_replay_store(
        self, fixture: Fixture, claims: dict[str, object]
    ) -> None:
        store = MemorySessionStore(clock=fixture.clock)
        bff = fixture.make_bff(
            session_store=store,
            default_return_to="/",
            backchannel_logout=BackchannelLogoutOptions(
                verify_logout_token=_user_1,
                replay_store=MemoryDpopReplayStore(clock=fixture.clock),
            ),
        )
        kept = await store_session(store, fixture.clock, user={"sub": "user-1"})
        token = _unsigned_logout_token(claims)
        response = await self.post(bff, {"logout_token": token})
        assert response.status == 400
        assert body_json(response)["error_description"] == "invalid logout_token"
        assert await store.read(kept) is not None

    async def test_refuses_a_malformed_token_with_a_replay_store(self, fixture: Fixture) -> None:
        store = MemorySessionStore(clock=fixture.clock)
        bff = fixture.make_bff(
            session_store=store,
            default_return_to="/",
            backchannel_logout=BackchannelLogoutOptions(
                verify_logout_token=_user_1,
                replay_store=MemoryDpopReplayStore(clock=fixture.clock),
            ),
        )
        for token in ("tok", "a.!!.c", "a.bm90IGpzb24.c", "a.WzFd.c"):
            response = await self.post(bff, {"logout_token": token})
            assert response.status == 400, token

    async def test_accepts_a_replayed_token_without_a_replay_store(self, fixture: Fixture) -> None:
        bff, _ = self.make_bc_bff(fixture, _user_1)
        token = _unsigned_logout_token({"jti": "j-1", "exp": 4_000_000_000})
        for _ in range(2):
            assert (await self.post(bff, {"logout_token": token})).status == 200

    def test_refuses_a_replay_store_without_spend(self, fixture: Fixture) -> None:
        with pytest.raises(TypeError, match="replay_store"):
            fixture.make_bff(
                session_store=MemorySessionStore(clock=fixture.clock),
                backchannel_logout=BackchannelLogoutOptions(
                    verify_logout_token=_user_1,
                    replay_store=object(),  # type: ignore[arg-type]
                ),
            )

    async def test_rejects_a_missing_logout_token(self, fixture: Fixture) -> None:
        bff, _ = self.make_bc_bff(fixture, _sub_x)
        response = await self.post(bff, {})
        assert response.status == 400
        assert body_json(response)["error_description"] == "missing logout_token"
        assert header(response, "cache-control") == "no-store"

    async def test_rejects_a_logout_token_outside_a_form_body(self, fixture: Fixture) -> None:
        bff, store = self.make_bc_bff(fixture, _user_1)
        session = await store_session(store, fixture.clock, user={"sub": "user-1"})
        response = await App(bff).request(
            "/auth/backchannel",
            method="POST",
            headers={"content-type": "application/json"},
            body=b'{"logout_token":"a.b.c"}',
        )
        assert response.status == 400
        assert await store.read(session) is not None

    async def test_rejects_a_multipart_body(self, fixture: Fixture) -> None:
        bff, store = self.make_bc_bff(fixture, _user_1)
        session = await store_session(store, fixture.clock, user={"sub": "user-1"})
        body = b'--b\r\nContent-Disposition: form-data; name="logout_token"\r\n\r\ntok\r\n--b--\r\n'
        response = await App(bff).request(
            "/auth/backchannel",
            method="POST",
            headers={"content-type": "multipart/form-data; boundary=b"},
            body=body,
        )
        assert response.status == 400
        assert await store.read(session) is not None

    async def test_does_not_route_head(self, fixture: Fixture) -> None:
        response = await App(fixture.make_bff()).request("/auth/session", method="HEAD")
        assert response.status == 404

    def raises(self, _token: str) -> BackchannelLogoutSubject:
        raise ValueError("bad signature")

    @pytest.mark.parametrize(
        "verify",
        [
            "raises",
            _no_subject,
            _empty_subject,
            _not_a_subject,
        ],
    )
    async def test_rejects_when_the_verifier_refuses(self, fixture: Fixture, verify: Any) -> None:
        bff, store = self.make_bc_bff(fixture, self.raises if verify == "raises" else verify)
        session = await store_session(store, fixture.clock, user={"sub": "user-1"})
        response = await self.post(bff, {"logout_token": "tok"})
        assert response.status == 400
        assert body_json(response) == {
            "error": "invalid_request",
            "error_description": "invalid logout_token",
        }
        assert await store.read(session) is not None

    async def test_refuses_a_session_mode_that_is_not_the_enum(self, fixture: Fixture) -> None:
        with pytest.raises(TypeError, match="session_mode"):
            fixture.make_bff(session_mode="shared")

    async def test_refuses_a_stateless_store(self, fixture: Fixture) -> None:
        with pytest.raises(ValueError, match="destroy_by_logout"):
            fixture.make_bff(
                session_store=EncryptedCookieSessionStore(secret=b"k" * 32, clock=fixture.clock),
                backchannel_logout=BackchannelLogoutOptions(verify_logout_token=_sub_x),
            )

    @pytest.mark.parametrize("max_body_bytes", [0, -1, 1.5, True, float("inf")])
    async def test_rejects_a_max_body_bytes_that_is_not_a_positive_integer(
        self, fixture: Fixture, max_body_bytes: Any
    ) -> None:
        with pytest.raises(ValueError, match="max_body_bytes"):
            self.make_bc_bff(fixture, _no_subject, max_body_bytes)


DEFAULT_LIMIT = 64 * 1024


def padded_logout(size: int) -> bytes:
    prefix = "logout_token=tok&pad="
    return (prefix + "a" * (size - len(prefix))).encode()


class AsgiWire:
    def __init__(self, body: bytes, chunk: int = 16 * 1024) -> None:
        self.chunks = [body[i : i + chunk] for i in range(0, len(body), chunk)] or [b""]
        self.pulled = 0
        self.sent: list[Message] = []

    async def receive(self) -> Message:
        if self.pulled < len(self.chunks):
            chunk = self.chunks[self.pulled]
            self.pulled += 1
            return {
                "type": "http.request",
                "body": chunk,
                "more_body": self.pulled < len(self.chunks),
            }
        return {"type": "http.disconnect"}

    async def send(self, message: Message) -> None:
        self.sent.append(message)

    @property
    def status(self) -> int:
        return int(self.sent[0]["status"])

    @property
    def body(self) -> bytes:
        return b"".join(m.get("body", b"") for m in self.sent[1:])


def http_scope(
    path: str, method: str = "POST", headers: list[tuple[bytes, bytes]] | None = None
) -> Scope:
    return {
        "type": "http",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [
            (b"host", b"localhost"),
            *(headers or [(b"content-type", FORM["content-type"].encode())]),
        ],
    }


class TestBackChannelBodyLimit:
    def counting_bff(
        self, fixture: Fixture, max_body_bytes: int | None = None
    ) -> tuple[Bff, list[str]]:
        verified: list[str] = []

        def verify(token: str) -> BackchannelLogoutSubject:
            verified.append(token)
            return BackchannelLogoutSubject(sub="user-1")

        options = (
            BackchannelLogoutOptions(verify_logout_token=verify)
            if max_body_bytes is None
            else BackchannelLogoutOptions(verify_logout_token=verify, max_body_bytes=max_body_bytes)
        )
        bff = fixture.make_bff(backchannel_logout=options)
        return bff, verified

    async def serve(self, bff: Bff, body: bytes) -> AsgiWire:
        wire = AsgiWire(body)
        await bff.asgi()(http_scope("/auth/backchannel"), wire.receive, wire.send)
        return wire

    @staticmethod
    def assert_refused(wire: AsgiWire) -> None:
        assert wire.status == 400
        headers = dict(wire.sent[0]["headers"])
        assert headers[b"cache-control"] == b"no-store"
        assert (
            wire.body
            == b'{"error":"invalid_request","error_description":"request body is too large"}'
        )

    async def test_accepts_a_body_of_exactly_the_default_limit(self, fixture: Fixture) -> None:
        bff, verified = self.counting_bff(fixture)
        wire = await self.serve(bff, padded_logout(DEFAULT_LIMIT))
        assert wire.status == 200
        assert verified == ["tok"]

    async def test_refuses_a_body_one_byte_over_the_limit_before_verifying(
        self, fixture: Fixture
    ) -> None:
        bff, verified = self.counting_bff(fixture)
        self.assert_refused(await self.serve(bff, padded_logout(DEFAULT_LIMIT + 1)))
        assert verified == []

    async def test_stops_reading_a_far_larger_body_at_the_limit(self, fixture: Fixture) -> None:
        bff, verified = self.counting_bff(fixture)
        wire = await self.serve(bff, padded_logout(4 * 1024 * 1024))
        assert wire.status in (400, 413)
        assert wire.pulled * 16 * 1024 <= 1024 * 1024 + 2 * 16 * 1024
        assert verified == []

    async def test_applies_a_configured_max_body_bytes(self, fixture: Fixture) -> None:
        bff, verified = self.counting_bff(fixture, 512)
        assert (await self.serve(bff, padded_logout(512))).status == 200
        self.assert_refused(await self.serve(bff, padded_logout(513)))
        assert verified == ["tok"]

    async def test_answers_other_paths_404_without_an_app(self, fixture: Fixture) -> None:
        bff, _ = self.counting_bff(fixture)
        wire = AsgiWire(b"")
        await bff.asgi()(http_scope("/elsewhere", "GET"), wire.receive, wire.send)
        assert wire.status == 404

    async def test_passes_other_paths_to_the_app(self, fixture: Fixture) -> None:
        bff, _ = self.counting_bff(fixture)
        reached: list[str] = []

        async def downstream(scope: Scope, receive: Any, send: Any) -> None:
            reached.append(scope["path"])
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        wire = AsgiWire(b"")
        await bff.asgi(downstream)(http_scope("/elsewhere", "GET"), wire.receive, wire.send)
        assert reached == ["/elsewhere"]
        assert wire.status == 204
        wire = AsgiWire(b"")
        await bff.asgi(downstream)(http_scope("/auth/session", "GET"), wire.receive, wire.send)
        assert wire.status == 200
        assert reached == ["/elsewhere"]


async def test_derives_redirect_uri_at_authorize_and_matches_it_at_exchange(
    fixture: Fixture,
) -> None:
    bff = fixture.make_bff(
        client=fixture.direct_client(redirect_uri=None),
        default_return_to="/",
        derive_redirect_uri=True,
    )
    app = App(bff)
    login = await app.request("/auth/login")
    location = header(login, "location")
    assert location is not None
    assert query_of(location).get("redirect_uri") == "http://localhost/auth/callback"
    callback = await fixture.authorize(location)
    response = await app.request(callback.removeprefix(ISSUER), cookies=jar(login))
    assert response.status == 302
    assert cookie_value(response, "oauth2_session")


class TestSessionProbe:
    async def test_reports_nobody_without_a_cookie(self, fixture: Fixture) -> None:
        response = await App(fixture.make_bff()).request("/auth/session")
        assert response.status == 200
        assert body_json(response) == {"isAuthenticated": False, "user": None}

    async def test_reports_the_user_claims_after_login(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff(resolve_user=_enterprise("id")))
        response = await app.request("/auth/session", cookies=[await login_cookie(fixture, app)])
        body = body_json(response)
        assert body["isAuthenticated"] is True
        assert body["user"] == {"id": "user-1", "plan": "enterprise"}

    async def test_awaits_an_async_resolve_user(self, fixture: Fixture) -> None:
        async def resolve(tokens: TokenBundle, claims: Any) -> dict[str, object]:
            return {"id": "user-1", "token": tokens.access_token.expose() != ""}

        app = App(fixture.make_bff(resolve_user=resolve))
        response = await app.request("/auth/session", cookies=[await login_cookie(fixture, app)])
        assert body_json(response)["user"] == {"id": "user-1", "token": True}

    async def test_reports_nobody_for_a_cookie_the_store_no_longer_holds(
        self, fixture: Fixture
    ) -> None:
        response = await App(fixture.make_bff()).request(
            "/auth/session", cookies=["oauth2_session=forgotten"]
        )
        assert body_json(response) == {"isAuthenticated": False, "user": None}


def page_request(cookie: str | None = None) -> Request:
    headers = (("cookie", cookie),) if cookie else ()
    return Request(method="GET", url="http://localhost/page", headers=headers)


class TestReadSession:
    async def test_reports_nobody_without_a_session_cookie(self, fixture: Fixture) -> None:
        read = await fixture.make_bff().read_session(page_request())
        assert read.state.is_authenticated is False
        assert read.state.user is None
        assert read.state.session_expires_in is None
        assert read.state.logout_url is None
        assert read.set_cookie_headers == ()

    async def test_reports_the_user_expiry_and_sign_out_url(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(resolve_user=_enterprise("sub"))
        cookie = await login_cookie(fixture, App(bff))
        read = await bff.read_session(page_request(cookie))
        assert read.state.is_authenticated is True
        assert read.state.user == {"sub": TEST_USER.id, "plan": "enterprise"}
        assert read.state.logout_url == "/auth/logout"
        assert read.state.session_expires_in == 3600

    async def test_answers_what_the_session_probe_answers(self, fixture: Fixture) -> None:
        bff = fixture.make_bff()
        app = App(bff)
        cookie = await login_cookie(fixture, app)
        probed = body_json(await app.request("/auth/session", cookies=[cookie]))
        state = (await bff.read_session(page_request(cookie))).state
        assert probed == {
            "isAuthenticated": state.is_authenticated,
            "user": state.user,
            "sessionExpiresIn": state.session_expires_in,
            "logoutUrl": state.logout_url,
        }

    async def test_needs_no_csrf_header(self, fixture: Fixture) -> None:
        bff = fixture.make_csrf_bff()
        cookie = await seed_session(bff, user={"sub": TEST_USER.id})
        assert (await App(bff).request("/auth/session", cookies=[cookie])).status == 403
        assert (await bff.read_session(page_request(cookie))).state.is_authenticated is True

    async def test_reports_nobody_for_a_cookie_the_store_no_longer_holds(
        self, fixture: Fixture
    ) -> None:
        read = await fixture.make_bff().read_session(page_request("oauth2_session=forgotten"))
        assert read.state.is_authenticated is False

    async def test_keeps_a_young_session_without_touching_its_cookie(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(
            session_max_age=timedelta(minutes=1),
            cookie=BffCookieOptions(secure=False, max_age="session"),
        )
        cookie = await seed_session(bff, created_at=fixture.clock.now() - timedelta(seconds=59))
        read = await bff.read_session(page_request(cookie))
        assert read.state.is_authenticated is True
        assert read.set_cookie_headers == ()

    async def test_leaves_the_sessions_age_to_the_app_in_shared_mode(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(
            session_mode=SessionMode.SHARED,
            session_max_age=timedelta(minutes=1),
            cookie=BffCookieOptions(name="session_id", secure=False),
        )
        cookie = await seed_session(bff, created_at=fixture.clock.now() - timedelta(hours=1))
        assert (await bff.read_session(page_request(cookie))).state.is_authenticated is True


class TestLogoutHandler:
    async def test_destroys_the_session_clears_the_cookie_and_redirects(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff()
        app = App(bff)
        cookie = await seed_session(bff, user={"sub": TEST_USER.id})
        response = await app.request("/auth/logout", method="POST", cookies=[cookie])
        assert response.status == 303
        assert header(response, "location") == "/home"
        assert any(c.startswith("oauth2_session=;") for c in set_cookies(response))
        assert header(response, "cache-control") == "no-store"
        assert await read_session(bff, cookie) is None
        probe = await app.request("/auth/session", cookies=[cookie])
        assert body_json(probe) == {"isAuthenticated": False, "user": None}

    async def test_is_reachable_with_get(self, fixture: Fixture) -> None:
        bff = fixture.make_bff()
        cookie = await seed_session(bff, user={"sub": TEST_USER.id})
        response = await App(bff).request("/auth/logout", cookies=[cookie])
        assert response.status == 302
        assert any(c.startswith("oauth2_session=") for c in set_cookies(response))
        assert await read_session(bff, cookie) is None

    async def test_revokes_the_refresh_token(self, fixture: Fixture) -> None:
        bff = fixture.make_bff()
        app = App(bff)
        cookie = await login_cookie(fixture, app)
        stored = await read_session(bff, cookie)
        assert stored is not None
        assert stored.refresh_token is not None
        assert (
            await fixture.services.token_service.get_refresh_token(stored.refresh_token.expose())
            is not None
        )
        await app.request("/auth/logout", method="POST", cookies=[cookie])
        assert (
            await fixture.services.token_service.get_refresh_token(stored.refresh_token.expose())
            is None
        )

    async def test_signs_out_locally_when_revocation_fails(
        self, fixture: Fixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def fail(*_args: Any, **_kwargs: Any) -> None:
            raise RuntimeError("revocation endpoint down")

        monkeypatch.setattr(DirectClient, "revoke", fail)
        bff = fixture.make_bff()
        cookie = await seed_session(bff, refresh_token="rt")
        response = await App(bff).request("/auth/logout", method="POST", cookies=[cookie])
        assert response.status == 303
        assert await read_session(bff, cookie) is None

    async def test_redirects_to_default_return_to_past_max_return_to_length(
        self, fixture: Fixture
    ) -> None:
        response = await App(fixture.make_bff(max_return_to_length=10)).request(
            "/auth/logout?return_to=/dashboard/x"
        )
        assert response.status == 302
        assert header(response, "location") == "/home"

    @pytest.mark.parametrize(
        "evil", ["https%3A%2F%2Fevil.example%2Fx", "%2F%2Fevil.example", "%2F%5Cevil.example"]
    )
    async def test_ignores_an_external_return_to(self, fixture: Fixture, evil: str) -> None:
        response = await App(fixture.make_bff()).request(f"/auth/logout?return_to={evil}")
        assert response.status == 302
        assert header(response, "location") == "/home"


class TestRoutes:
    async def test_serves_the_default_auth_paths(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff())
        assert (await app.request("/auth/session")).status == 200
        assert (await app.request("/session")).status == 404

    async def test_answers_only_the_routes_methods(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff())
        assert (await app.request("/auth/session", method="POST")).status == 404
        assert (await app.request("/auth/callback", method="POST")).status == 404
        assert (await app.request("/auth/login", method="PUT")).status == 404

    async def test_serves_a_configured_base_path(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(
            paths=BffPaths(
                base_path="/session",
                login="/session/login",
                callback="/session/callback",
                logout="/session/logout",
                session="/session/whoami",
                backchannel="/session/backchannel",
            )
        )
        app = App(bff)
        assert (await app.request("/session/whoami")).status == 200
        assert (await app.request("/session/session/whoami")).status == 404
        assert bff.paths.session == "/session/whoami"

    async def test_serves_the_paths_verbatim_when_base_path_is_empty(
        self, fixture: Fixture
    ) -> None:
        app = App(fixture.make_bff(paths=BffPaths(base_path="")))
        assert (await app.request("/auth/session")).status == 200
        assert (await app.request("/session")).status == 404

    async def test_ignores_a_trailing_slash_on_base_path(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(paths=BffPaths(base_path="/auth/"))
        assert bff.paths.base_path == "/auth"
        app = App(bff)
        assert (await app.request("/auth/session")).status == 200
        assert (await app.request("/auth/auth/session")).status == 404


class TestPathValidation:
    async def test_rejects_a_path_outside_a_non_empty_base_path(self, fixture: Fixture) -> None:
        with pytest.raises(ValueError, match=r'session \("/whoami"\)') as caught:
            fixture.make_bff(
                paths=BffPaths(
                    base_path="/session",
                    login="/session/login",
                    callback="/session/callback",
                    logout="/session/logout",
                    session="/whoami",
                    backchannel="/session/backchannel",
                )
            )
        assert 'paths.base_path "/session"' in str(caught.value)

    async def test_rejects_a_path_equal_to_base_path(self, fixture: Fixture) -> None:
        with pytest.raises(ValueError, match=r'session \("/auth"\)'):
            fixture.make_bff(paths=BffPaths(base_path="/auth", session="/auth"))

    async def test_ignores_the_backchannel_path_while_back_channel_logout_is_off(
        self, fixture: Fixture
    ) -> None:
        app = App(fixture.make_bff(paths=BffPaths(base_path="/auth", backchannel="/elsewhere")))
        assert (await app.request("/auth/session")).status == 200
        assert (await app.request("/elsewhere", method="POST")).status == 404

    async def test_checks_the_backchannel_path_once_back_channel_logout_is_on(
        self, fixture: Fixture
    ) -> None:
        with pytest.raises(ValueError, match=r'backchannel \("/elsewhere"\)'):
            fixture.make_bff(
                backchannel_logout=BackchannelLogoutOptions(verify_logout_token=_sub_x),
                paths=BffPaths(base_path="/auth", backchannel="/elsewhere"),
            )


class TestVerifiedIdTokens:
    def test_refuses_a_client_that_cannot_verify_id_tokens(self, fixture: Fixture) -> None:
        client = fixture.direct_client(
            endpoints=AuthorizationServerEndpoints(token=TOKEN_URL),
            expected_issuer=None,
            id_token_keys=None,
        )
        with pytest.raises(TypeError, match="ID tokens, which must be verified"):
            fixture.make_bff(client=client)

    async def test_verifies_logout_tokens_with_the_client_by_default(
        self, fixture: Fixture
    ) -> None:
        store = MemorySessionStore(clock=fixture.clock)
        bff = fixture.make_bff(session_store=store, backchannel_logout=BackchannelLogoutOptions())
        now = int(fixture.clock.now().timestamp())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": fixture.client.client_id,
            "iat": now,
            "exp": now + 120,
            "jti": "j-1",
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
            "sub": "user-1",
        }
        target = await store_session(store, fixture.clock, user={"sub": "user-1"})
        forged = signed_jwt({**claims, "aud": "another-client"}, {"typ": "logout+jwt"})
        refused = await App(bff).request(
            "/auth/backchannel", method="POST", headers=FORM, body=form({"logout_token": forged})
        )
        assert refused.status == 400
        assert await store.read(target) is not None
        token = signed_jwt(claims, {"typ": "logout+jwt"})
        response = await App(bff).request(
            "/auth/backchannel", method="POST", headers=FORM, body=form({"logout_token": token})
        )
        assert response.status == 200
        assert await store.read(target) is None

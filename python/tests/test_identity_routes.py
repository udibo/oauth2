"""IdentityRoutes, ported from the TypeScript ``honoIdentityRoutes`` tests."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import pytest

from udibo.oauth2.asgi import Message
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity import (
    DeliveryHooks,
    DeliveryMessage,
    IdentityError,
    IdentityService,
    PasswordCredential,
    PasswordPolicy,
)
from udibo.oauth2.identity.routes import (
    IdentityAction,
    IdentityCsrfOptions,
    IdentityPaths,
    IdentityRoutes,
)

from ._identity_service import MemoryUserStore, TestUser, service_without_floor, tokens_for

SESSION_HEADER = "x-test-session-user"
DEFAULT_LIMIT = 64 * 1024
CHUNK_BYTES = 16 * 1024
CREDENTIALS = {"password": "hunter2hunter2", "email": "c@b.co"}
ROUTES = [
    "/auth/signup",
    "/auth/signin",
    "/auth/password/reset-request",
    "/auth/password/reset",
    "/auth/email/verify",
]


class RecordingStore(MemoryUserStore):
    def __init__(self) -> None:
        super().__init__()
        self.profiles: list[dict[str, object]] = []
        self.verified_calls: list[tuple[str, str | None]] = []

    async def create(
        self, profile: Mapping[str, object], credential: PasswordCredential, /
    ) -> TestUser:
        self.profiles.append(dict(profile))
        return await super().create(profile, credential)

    async def mark_email_verified(self, user_id: str, email: str | None = None, /) -> None:
        self.verified_calls.append((user_id, email))
        await super().mark_email_verified(user_id, email)


def header_session(request: Request) -> str | None:
    return request.header(SESSION_HEADER)


async def answer_json(request: Request, user: TestUser, action: IdentityAction) -> Response:
    del request
    return Response(
        status=200,
        headers=(("content-type", "application/json"),),
        body=json.dumps({"action": action.value, "userId": user.id}).encode(),
    )


@dataclass
class Built:
    routes: IdentityRoutes[TestUser]
    service: IdentityService[TestUser]
    store: RecordingStore
    sent: list[DeliveryMessage] = field(default_factory=list[DeliveryMessage])

    async def post(
        self,
        path: str,
        body: bytes,
        content_type: str,
        headers: Mapping[str, str] | None = None,
        *,
        origin: str = "http://localhost",
    ) -> Response:
        request = Request(
            method="POST",
            url=f"{origin}{path}",
            headers=(("content-type", content_type), *(headers or {}).items()),
            body=body,
        )
        response = await self.routes.handle(request)
        assert response is not None, path
        return response

    async def post_json(
        self, path: str, body: object, headers: Mapping[str, str] | None = None
    ) -> Response:
        return await self.post(path, json.dumps(body).encode(), "application/json", headers)

    async def post_form(
        self, path: str, body: Mapping[str, str], headers: Mapping[str, str] | None = None
    ) -> Response:
        from urllib.parse import urlencode  # noqa: PLC0415 - test-only encoding

        return await self.post(
            path, urlencode(body).encode(), "application/x-www-form-urlencoded", headers
        )

    async def signed_up_with_link(self, email: str = "a@b.co") -> tuple[TestUser, str]:
        user = await self.service.sign_up(password="hunter2hunter2", profile={"email": email})
        await self.service.request_email_verification(user_id=user.id, email=email)
        return user, self.sent[-1].token.expose()


def build(
    *,
    with_auth_hook: bool = True,
    password_policy: PasswordPolicy | None = None,
    csrf: IdentityCsrfOptions | None = None,
    max_body_bytes: int = DEFAULT_LIMIT,
    session_user_id: Callable[[Request], str | None | Awaitable[str | None]]
    | None = header_session,
) -> Built:
    store = RecordingStore()
    sent: list[DeliveryMessage] = []
    options: dict[str, Any] = {}
    if password_policy is not None:
        options["password_policy"] = password_policy
    service = service_without_floor(
        users=store,
        tokens=tokens_for(),
        delivery=DeliveryHooks(
            send_password_reset=sent.append, send_email_verification=sent.append
        ),
        base_url="https://app.example",
        **options,
    )
    routes = IdentityRoutes(
        service,
        on_authenticated=answer_json if with_auth_hook else None,
        session_user_id=session_user_id,
        prefix="/auth",
        csrf=csrf,
        max_body_bytes=max_body_bytes,
    )
    return Built(routes, service, store, sent)


def body_of(response: Response) -> Any:
    return json.loads(response.body)


class TestRoutes:
    async def test_signs_up_then_signs_in(self) -> None:
        built = build()
        signup = await built.post_json(
            "/auth/signup", {"password": "hunter2hunter2", "email": "a@b.co"}
        )
        assert signup.status == 200
        assert body_of(signup)["action"] == "signUp"
        ok = await built.post_json(
            "/auth/signin", {"identifier": "a@b.co", "password": "hunter2hunter2"}
        )
        assert ok.status == 200
        assert body_of(ok)["action"] == "signIn"
        bad = await built.post_json("/auth/signin", {"identifier": "a@b.co", "password": "wrong"})
        assert bad.status == 401
        assert body_of(bad) == {"error": "invalid_credentials"}

    async def test_a_reset_request_is_always_ok_and_a_reset_spends_the_token(self) -> None:
        built = build()
        await built.post_json("/auth/signup", {"password": "oldpassword1", "email": "a@b.co"})
        unknown = await built.post_json("/auth/password/reset-request", {"email": "ghost@b.co"})
        assert (unknown.status, body_of(unknown)) == (200, {"ok": True})
        assert built.sent == []
        known = await built.post_json("/auth/password/reset-request", {"email": "a@b.co"})
        assert known.status == 200
        assert len(built.sent) == 1
        token = built.sent[0].token.expose()
        reset = await built.post_json(
            "/auth/password/reset", {"token": token, "password": "newpassword1"}
        )
        assert reset.status == 200
        ok = await built.post_json(
            "/auth/signin", {"identifier": "a@b.co", "password": "newpassword1"}
        )
        assert ok.status == 200
        replay = await built.post_json(
            "/auth/password/reset", {"token": token, "password": "again12345"}
        )
        assert (replay.status, body_of(replay)) == (400, {"error": "invalid_token"})

    async def test_email_verify_spends_a_valid_token_and_refuses_a_bad_one(self) -> None:
        built = build()
        user, token = await built.signed_up_with_link()
        session = {SESSION_HEADER: user.id}
        ok = await built.post_json("/auth/email/verify", {"token": token}, session)
        assert (ok.status, body_of(ok)) == (200, {"ok": True, "userId": user.id})
        bad = await built.post_json("/auth/email/verify", {"token": "nope"}, session)
        assert (bad.status, body_of(bad)) == (400, {"error": "token_invalid"})

    async def test_email_verify_asks_a_request_without_a_session_to_sign_in(self) -> None:
        built = build()
        user, token = await built.signed_up_with_link()
        for _ in range(2):
            refused = await built.post_json("/auth/email/verify", {"token": token})
            assert (refused.status, body_of(refused)) == (401, {"error": "sign_in_required"})
        assert built.store.verified_calls == []
        ok = await built.post_json(
            "/auth/email/verify", {"token": token}, {SESSION_HEADER: user.id}
        )
        assert body_of(ok) == {"ok": True, "userId": user.id}
        assert built.store.verified_calls == [(user.id, "a@b.co")]

    async def test_email_verify_refuses_another_accounts_session(self) -> None:
        built = build()
        other = await built.service.sign_up(password="hunter2hunter2", profile={"email": "o@b.co"})
        owner, token = await built.signed_up_with_link()
        refused = await built.post_json(
            "/auth/email/verify", {"token": token}, {SESSION_HEADER: other.id}
        )
        assert (refused.status, body_of(refused)) == (403, {"error": "wrong_account"})
        assert built.store.verified_calls == []
        ok = await built.post_json(
            "/auth/email/verify", {"token": token}, {SESSION_HEADER: owner.id}
        )
        assert body_of(ok) == {"ok": True, "userId": owner.id}
        assert built.store.verified_calls == [(owner.id, "a@b.co")]

    async def test_email_verify_awaits_an_async_session_lookup(self) -> None:
        async def lookup(request: Request) -> str | None:
            return request.header(SESSION_HEADER)

        built = build(session_user_id=lookup)
        user, token = await built.signed_up_with_link()
        ok = await built.post_json(
            "/auth/email/verify", {"token": token}, {SESSION_HEADER: user.id}
        )
        assert body_of(ok) == {"ok": True, "userId": user.id}

    async def test_email_verify_refuses_a_session_reader_answering_a_non_string(self) -> None:
        built = build(session_user_id=lambda _r: 7)  # type: ignore[arg-type,return-value]
        _, token = await built.signed_up_with_link()
        with pytest.raises(TypeError, match="session_user_id"):
            await built.post_json("/auth/email/verify", {"token": token})
        assert built.store.verified_calls == []

    async def test_accepts_a_form_encoded_body(self) -> None:
        built = build()
        response = await built.post_form(
            "/auth/signup", {"password": "hunter2hunter2", "email": "f@b.co"}
        )
        assert response.status == 200
        assert built.store.profiles == [{"email": "f@b.co"}]

    @pytest.mark.parametrize(
        "content_type", ["text/plain", "multipart/form-data; boundary=x", "application/xml"]
    )
    async def test_reads_another_media_type_as_an_empty_body(self, content_type: str) -> None:
        built = build()
        response = await built.post("/auth/signup", b"password=hunter2hunter2", content_type)
        assert (response.status, body_of(response)) == (400, {"error": "invalid_request"})

    async def test_maps_an_identity_error_to_its_code_and_status(self) -> None:
        class Taken(RecordingStore):
            async def create(
                self, profile: Mapping[str, object], credential: PasswordCredential, /
            ) -> TestUser:
                raise IdentityError("identifier_taken")

        service = service_without_floor(users=Taken(), tokens=tokens_for())
        routes = IdentityRoutes(service, on_authenticated=answer_json)
        response = await routes.handle(
            Request(
                method="POST",
                url="http://localhost/signup",
                headers=(("content-type", "application/json"),),
                body=json.dumps({"password": "hunter2hunter2", "email": "d@b.co"}).encode(),
            )
        )
        assert response is not None
        assert (response.status, body_of(response)) == (409, {"error": "identifier_taken"})

    async def test_adds_retry_after_to_a_rate_limit(self) -> None:
        class Limited(RecordingStore):
            async def find_by_email(self, email: str, /) -> TestUser | None:
                raise IdentityError(
                    "rate_limited", retry_after=timedelta(seconds=2, milliseconds=1)
                )

        service = service_without_floor(users=Limited(), tokens=tokens_for())
        routes = IdentityRoutes(service)
        response = await routes.handle(
            Request(
                method="POST",
                url="http://localhost/password/reset-request",
                headers=(("content-type", "application/json"),),
                body=b'{"email":"a@b.co"}',
            )
        )
        assert response is not None
        assert response.status == 429
        assert response.header("retry-after") == "3"

    async def test_lets_any_other_exception_propagate(self) -> None:
        class Broken(RecordingStore):
            async def find_by_email(self, email: str, /) -> TestUser | None:
                raise RuntimeError("store down")

        routes = IdentityRoutes(service_without_floor(users=Broken(), tokens=tokens_for()))
        with pytest.raises(RuntimeError, match="store down"):
            await routes.handle(
                Request(
                    method="POST",
                    url="http://localhost/password/reset-request",
                    headers=(("content-type", "application/json"),),
                    body=b'{"email":"a@b.co"}',
                )
            )

    async def test_coerces_a_numeric_json_password_so_the_policy_applies(self) -> None:
        built = build(password_policy=PasswordPolicy())
        response = await built.post_json("/auth/signup", {"password": 12345, "email": "n@b.co"})
        assert (response.status, body_of(response)["error"]) == (422, "weak_password")
        signin = await built.post_json(
            "/auth/signin", {"identifier": "n@b.co", "password": "12345"}
        )
        assert signin.status == 401

    @pytest.mark.parametrize(
        ("password", "coerced"),
        [
            ({"length": 12}, "[object Object]"),
            ([1, None, [2.5, True]], "1,,2.5,true"),
            (1e21, "1e+21"),
            (10**400, "Infinity"),
            (False, "false"),
        ],
    )
    async def test_hands_the_policy_the_string_the_credential_is_hashed_from(
        self, password: object, coerced: str
    ) -> None:
        seen: list[object] = []

        def record(value: str) -> None:
            seen.append(value)

        built = build(password_policy=PasswordPolicy(min_length=1, validators=(record,)))
        body = json.dumps({"password": password, "email": "o@b.co"})
        response = await built.post("/auth/signup", body.encode(), "application/json")
        assert response.status == 200
        assert seen == [coerced]
        signin = await built.post_json(
            "/auth/signin", {"identifier": "o@b.co", "password": coerced}
        )
        assert signin.status == 200

    async def test_refuses_an_array_password_by_its_coerced_length(self) -> None:
        built = build(password_policy=PasswordPolicy(), max_body_bytes=2 * 1024 * 1024)
        response = await built.post_json(
            "/auth/signup", {"password": ["a" * 100_000] * 10, "email": "arr@b.co"}
        )
        assert (response.status, body_of(response)["error"]) == (422, "weak_password")
        assert built.store.profiles == []

    async def test_keeps_profile_fields_at_their_json_types(self) -> None:
        built = build(password_policy=PasswordPolicy())
        profile = {
            "email": "p@b.co",
            "emailVerified": False,
            "age": 41,
            "nickname": None,
            "address": {"city": "Portland"},
            "tags": ["a", "b"],
        }
        response = await built.post_json("/auth/signup", {"password": "hunter2hunter2", **profile})
        assert response.status == 200
        assert built.store.profiles == [profile]

    async def test_coerces_the_string_fields_of_the_profile(self) -> None:
        built = build()
        response = await built.post_json(
            "/auth/signup", {"password": "hunter2hunter2", "email": 7, "identifier": None}
        )
        assert response.status == 200
        assert built.store.profiles == [{"email": "7", "identifier": None}]

    @pytest.mark.parametrize("body", [["password"], "password", 42, None])
    async def test_reads_a_json_body_that_is_not_an_object_as_empty(self, body: object) -> None:
        built = build()
        response = await built.post_json("/auth/signup", body)
        assert (response.status, body_of(response)) == (400, {"error": "invalid_request"})

    @pytest.mark.parametrize("body", [b"{not json", b"\xff\xfe", b'{"password": NaN}'])
    async def test_reads_json_that_does_not_parse_as_empty(self, body: bytes) -> None:
        built = build()
        response = await built.post("/auth/signup", body, "application/json")
        assert (response.status, body_of(response)) == (400, {"error": "invalid_request"})

    async def test_reads_a_json_body_with_a_byte_order_mark(self) -> None:
        built = build()
        body = "﻿" + json.dumps({"password": "hunter2hunter2", "email": "bom@b.co"})
        response = await built.post("/auth/signup", body.encode(), "application/json")
        assert response.status == 200

    async def test_does_not_mount_sign_up_or_sign_in_without_on_authenticated(self) -> None:
        built = build(with_auth_hook=False)
        for path in ("/auth/signup", "/auth/signin"):
            request = Request(method="POST", url=f"http://localhost{path}", body=b"{}")
            assert await built.routes.handle(request) is None
        assert not built.routes.owns_path("/auth/signup")
        reset = await built.post_json("/auth/password/reset-request", {"email": "x@y.co"})
        assert reset.status == 200

    async def test_does_not_mount_email_verify_without_session_user_id(self) -> None:
        built = build(session_user_id=None)
        _, token = await built.signed_up_with_link()
        request = Request(
            method="POST",
            url="http://localhost/auth/email/verify",
            headers=(("content-type", "application/json"),),
            body=json.dumps({"token": token}).encode(),
        )
        assert await built.routes.handle(request) is None
        assert built.store.verified_calls == []
        assert built.routes.mounted_paths == (
            "/auth/signup",
            "/auth/signin",
            "/auth/password/reset-request",
            "/auth/password/reset",
        )

    async def test_answers_none_for_another_path_or_method(self) -> None:
        built = build()
        for method, url in (
            ("POST", "http://localhost/auth/other"),
            ("POST", "http://localhost/signup"),
            ("GET", "http://localhost/auth/signup"),
            ("HEAD", "http://localhost/auth/signin"),
        ):
            assert await built.routes.handle(Request(method=method, url=url)) is None

    async def test_refuses_an_on_authenticated_answer_that_is_not_a_response(self) -> None:
        service = service_without_floor(users=RecordingStore(), tokens=tokens_for())
        routes = IdentityRoutes(service, on_authenticated=lambda *_: "ok")  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="on_authenticated"):
            await routes.handle(
                Request(
                    method="POST",
                    url="http://localhost/signup",
                    headers=(("content-type", "application/json"),),
                    body=b'{"password":"hunter2hunter2","email":"x@b.co"}',
                )
            )

    async def test_takes_a_sync_on_authenticated_hook(self) -> None:
        service = service_without_floor(users=RecordingStore(), tokens=tokens_for())
        routes = IdentityRoutes(service, on_authenticated=lambda _r, user, _a: Response(status=204))
        response = await routes.handle(
            Request(
                method="POST",
                url="http://localhost/signup",
                headers=(("content-type", "application/json"),),
                body=b'{"password":"hunter2hunter2","email":"x@b.co"}',
            )
        )
        assert response is not None
        assert response.status == 204

    async def test_serves_custom_paths(self) -> None:
        service = service_without_floor(users=RecordingStore(), tokens=tokens_for())
        routes = IdentityRoutes(
            service,
            on_authenticated=answer_json,
            paths=IdentityPaths(sign_up="/register"),
            prefix="/id",
        )
        assert routes.mounted_paths[0] == "/id/register"
        assert routes.owns_path("/id/signin")
        assert not routes.owns_path("/id/signup")
        assert routes.prefix == "/id"
        assert routes.paths.sign_up == "/register"


class TestReviewCases:
    async def test_drops_a_proto_member_from_the_profile(self) -> None:
        built = build()
        body = {"password": "hunter2hunter2", "email": "p@b.co", "__proto__": {"admin": True}}
        assert (await built.post_json("/auth/signup", body)).status == 200
        await built.post_form(
            "/auth/signup", {"password": "hunter2hunter2", "email": "q@b.co", "__proto__": "x"}
        )
        assert built.store.profiles == [{"email": "p@b.co"}, {"email": "q@b.co"}]

    async def test_keeps_a_byte_order_mark_in_a_form_name(self) -> None:
        built = build()
        response = await built.post(
            "/auth/signup",
            "\ufeffpassword=hunter2hunter2&email=b%40b.co".encode(),
            "application/x-www-form-urlencoded",
        )
        assert (response.status, body_of(response)) == (400, {"error": "invalid_request"})

    async def test_maps_an_identity_error_the_hook_raises(self) -> None:
        async def refuse(request: Request, user: TestUser, action: IdentityAction) -> Response:
            raise IdentityError("email_not_verified")

        service = service_without_floor(users=RecordingStore(), tokens=tokens_for())
        routes = IdentityRoutes(service, on_authenticated=refuse)
        response = await routes.handle(
            Request(
                method="POST",
                url="http://localhost/signup",
                headers=(("content-type", "application/json"),),
                body=b'{"password":"hunter2hunter2","email":"x@b.co"}',
            )
        )
        assert response is not None
        assert body_of(response) == {"error": "email_not_verified"}

    async def test_an_empty_session_user_id_verifies_nothing(self) -> None:
        built = build(session_user_id=lambda _r: "")
        _, token = await built.signed_up_with_link()
        response = await built.post_json("/auth/email/verify", {"token": token})
        assert response.status in (401, 403)
        assert built.store.verified_calls == []

    @pytest.mark.parametrize(
        "headers",
        [
            (("sec-fetch-site", "same-origin"), ("sec-fetch-site", "cross-site")),
            (("origin", "http://localhost"), ("origin", "https://evil.example")),
            (("sec-fetch-site", ""), ("origin", "https://evil.example")),
            (("Sec-Fetch-Site", "cross-site"),),
        ],
    )
    async def test_refuses_repeated_or_empty_browser_headers(
        self, headers: tuple[tuple[str, str], ...]
    ) -> None:
        built = build()
        response = await built.routes.handle(
            Request(
                method="POST",
                url="http://localhost/auth/signup",
                headers=(("content-type", "application/json"), *headers),
                body=json.dumps(CREDENTIALS).encode(),
            )
        )
        assert response is not None
        assert response.status == 403
        assert built.store.profiles == []

    async def test_a_same_site_request_passes_only_from_an_allow_listed_origin(self) -> None:
        built = build(csrf=IdentityCsrfOptions(allowed_origins=["https://app.localhost"]))
        allowed = await built.post_json(
            "/auth/signup",
            CREDENTIALS,
            {"origin": "https://app.localhost", "sec-fetch-site": "same-site"},
        )
        assert allowed.status == 200
        refused = await built.post_json(
            "/auth/signin",
            CREDENTIALS,
            {"origin": "https://other.localhost", "sec-fetch-site": "same-site"},
        )
        assert refused.status == 403

    async def test_a_cross_site_post_never_reaches_the_app_behind(self) -> None:
        built = build()
        reached: list[str] = []

        async def inner(scope: Any, receive: Any, send: Any) -> None:
            reached.append(scope["path"])

        app = built.routes.asgi(inner)
        result = Asgi()

        async def receive() -> Message:
            return {"type": "http.request", "body": json.dumps(CREDENTIALS).encode()}

        async def send(message: Message) -> None:
            if message["type"] == "http.response.start":
                result.status = message["status"]

        await app(
            {
                "type": "http",
                "method": "POST",
                "scheme": "http",
                "path": "/auth/signup",
                "raw_path": b"/auth/signup",
                "query_string": b"",
                "headers": [
                    (b"host", b"localhost"),
                    (b"content-type", b"application/json"),
                    (b"sec-fetch-site", b"cross-site"),
                ],
            },
            receive,
            send,
        )
        assert result.status == 403
        assert reached == []
        assert built.store.profiles == []


class TestOptions:
    def test_checks_its_options(self) -> None:
        service = service_without_floor(users=RecordingStore(), tokens=tokens_for())
        bad: list[tuple[dict[str, Any], type[Exception]]] = [
            ({"csrf": False}, TypeError),
            ({"csrf": {"enabled": False}}, TypeError),
            ({"paths": {"sign_up": "/x"}}, TypeError),
            ({"on_authenticated": "nope"}, TypeError),
            ({"session_user_id": 1}, TypeError),
            ({"max_body_bytes": 0}, ValueError),
            ({"max_body_bytes": -1}, ValueError),
            ({"max_body_bytes": 1.5}, TypeError),
            ({"max_body_bytes": True}, TypeError),
            ({"prefix": "auth"}, ValueError),
            ({"prefix": "/auth/"}, ValueError),
        ]
        for options, error in bad:
            with pytest.raises(error):
                IdentityRoutes(service, **options)
        with pytest.raises(ValueError, match=r"paths\.sign_in"):
            IdentityPaths(sign_in="signin")
        with pytest.raises(TypeError):
            IdentityCsrfOptions(enabled="no")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            IdentityCsrfOptions(allowed_origins="https://a.example")
        with pytest.raises(TypeError):
            IdentityCsrfOptions(allowed_origins=[1])  # type: ignore[list-item]
        for origin in (
            "https://a.example/",
            "https://a.example/x",
            "null",
            "a.example",
            "HTTPS://A.example",
        ):
            with pytest.raises(ValueError, match="serialized origins"):
                IdentityCsrfOptions(allowed_origins=[origin])
        for paths in (
            IdentityPaths(sign_up="/x", sign_in="/x"),
            IdentityPaths(reset_password="/password/reset-request"),
        ):
            with pytest.raises(ValueError, match="repeats"):
                IdentityRoutes(service, on_authenticated=answer_json, paths=paths)
        # Only mounted routes collide.
        IdentityRoutes(service, paths=IdentityPaths(sign_up="/x", sign_in="/x"))
        for bad_path in ("/<int:id>", "/a b", "/caf\u00e9", "/a%20b", "/a?b", "/a#b", ""):
            with pytest.raises(ValueError, match="unreserved"):
                IdentityPaths(sign_up=bad_path)
        assert IdentityCsrfOptions(allowed_origins=["https://a.example"]).allowed_origins == (
            "https://a.example",
        )
        assert IdentityRoutes(service).max_body_bytes == DEFAULT_LIMIT


class TestCrossSite:
    async def test_refuses_a_form_post_the_browser_reports_as_cross_site(self) -> None:
        built = build()
        response = await built.post_form(
            "/auth/signup",
            CREDENTIALS,
            {"origin": "https://evil.example", "sec-fetch-site": "cross-site"},
        )
        assert (response.status, body_of(response)) == (403, {"error": "forbidden_origin"})
        assert built.store.profiles == []

    async def test_refuses_a_sibling_site_of_the_same_registrable_domain(self) -> None:
        built = build()
        response = await built.post_json(
            "/auth/signin",
            CREDENTIALS,
            {"origin": "https://other.localhost", "sec-fetch-site": "same-site"},
        )
        assert (response.status, body_of(response)) == (403, {"error": "forbidden_origin"})

    async def test_accepts_a_request_the_browser_reports_as_same_origin(self) -> None:
        built = build()
        response = await built.post_form(
            "/auth/signup",
            CREDENTIALS,
            {"origin": "http://localhost", "sec-fetch-site": "same-origin"},
        )
        assert response.status == 200

    async def test_accepts_a_directly_navigated_request(self) -> None:
        built = build()
        response = await built.post_form(
            "/auth/password/reset-request", {"email": "c@b.co"}, {"sec-fetch-site": "none"}
        )
        assert response.status == 200

    async def test_accepts_a_caller_sending_neither_header(self) -> None:
        assert (await build().post_json("/auth/signup", CREDENTIALS)).status == 200

    async def test_falls_back_to_the_origin_host_without_sec_fetch_site(self) -> None:
        built = build()
        refused = await built.post_form(
            "/auth/signup", CREDENTIALS, {"origin": "https://evil.example"}
        )
        assert (refused.status, body_of(refused)) == (403, {"error": "forbidden_origin"})
        other_port = await built.post_form(
            "/auth/signup", CREDENTIALS, {"origin": "http://localhost:8080"}
        )
        assert other_port.status == 403
        accepted = await built.post_form(
            "/auth/signup", CREDENTIALS, {"origin": "https://localhost"}
        )
        assert accepted.status == 200

    async def test_refuses_an_http_origin_for_routes_served_over_https(self) -> None:
        built = build()
        from urllib.parse import urlencode  # noqa: PLC0415

        body = urlencode(CREDENTIALS).encode()
        form = "application/x-www-form-urlencoded"
        refused = await built.post(
            "/auth/signup", body, form, {"origin": "http://localhost"}, origin="https://localhost"
        )
        assert (refused.status, body_of(refused)) == (403, {"error": "forbidden_origin"})
        accepted = await built.post(
            "/auth/signup", body, form, {"origin": "https://localhost"}, origin="https://localhost"
        )
        assert accepted.status == 200

    @pytest.mark.parametrize("origin", ["null", "not a url", "localhost"])
    async def test_refuses_an_opaque_or_unparsable_origin(self, origin: str) -> None:
        response = await build().post_form("/auth/signup", CREDENTIALS, {"origin": origin})
        assert response.status == 403

    async def test_accepts_an_allow_listed_origin(self) -> None:
        built = build(csrf=IdentityCsrfOptions(allowed_origins=["https://app.example"]))
        response = await built.post_form(
            "/auth/signup",
            CREDENTIALS,
            {"origin": "https://app.example", "sec-fetch-site": "cross-site"},
        )
        assert response.status == 200
        refused = await built.post_form(
            "/auth/signup",
            {**CREDENTIALS, "email": "d@b.co"},
            {"origin": "https://app.example.evil", "sec-fetch-site": "cross-site"},
        )
        assert refused.status == 403
        no_origin = await built.post_form(
            "/auth/signup", {**CREDENTIALS, "email": "e@b.co"}, {"sec-fetch-site": "cross-site"}
        )
        assert no_origin.status == 403

    async def test_mounts_no_guard_when_disabled(self) -> None:
        built = build(csrf=IdentityCsrfOptions(enabled=False))
        response = await built.post_form(
            "/auth/signup",
            CREDENTIALS,
            {"origin": "https://evil.example", "sec-fetch-site": "cross-site"},
        )
        assert response.status == 200

    async def test_leaves_safe_methods_to_the_router(self) -> None:
        built = build()
        request = Request(
            method="GET",
            url="http://localhost/auth/signup",
            headers=(("sec-fetch-site", "cross-site"),),
        )
        assert await built.routes.handle(request) is None

    async def test_refuses_another_unsafe_method_before_passing_it_on(self) -> None:
        built = build()
        cross = Request(
            method="PUT",
            url="http://localhost/auth/signup",
            headers=(("sec-fetch-site", "cross-site"),),
        )
        refused = await built.routes.handle(cross)
        assert refused is not None
        assert refused.status == 403
        same = Request(method="PUT", url="http://localhost/auth/signup")
        assert await built.routes.handle(same) is None


def padded_sign_up(size: int) -> bytes:
    head = '{"password":"hunter2hunter2","email":"pad@b.co","bio":"'
    tail = '"}'
    return (head + "a" * (size - len(head) - len(tail)) + tail).encode()


@dataclass
class Asgi:
    status: int = 0
    headers: list[tuple[bytes, bytes]] = field(default_factory=list[tuple[bytes, bytes]])
    body: bytes = b""
    pulled: int = 0


async def call_asgi(
    app: Any,
    path: str,
    body: bytes,
    *,
    content_type: str,
    content_length: bool = False,
) -> Asgi:
    result = Asgi()
    chunks = [body[i : i + CHUNK_BYTES] for i in range(0, len(body), CHUNK_BYTES)] or [b""]
    headers = [(b"host", b"localhost"), (b"content-type", content_type.encode())]
    if content_length:
        headers.append((b"content-length", str(len(body)).encode()))
    index = 0

    async def receive() -> Message:
        nonlocal index
        chunk = chunks[index]
        index += 1
        result.pulled += len(chunk)
        return {"type": "http.request", "body": chunk, "more_body": index < len(chunks)}

    async def send(message: Message) -> None:
        if message["type"] == "http.response.start":
            result.status = message["status"]
            result.headers = list(message["headers"])
        else:
            result.body += message.get("body", b"")

    scope = {
        "type": "http",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": headers,
    }
    await app(scope, receive, send)
    return result


class TestBodyLimit:
    @pytest.mark.parametrize("route", ROUTES)
    async def test_stops_reading_at_the_limit_and_answers_413(self, route: str) -> None:
        built = build()
        body = b"email=a%40b.co&password=hunter2hunter2&pad=" + b"a" * (1024 * 1024)
        answer = await call_asgi(
            built.routes.asgi(), route, body, content_type="application/x-www-form-urlencoded"
        )
        assert answer.status == 413
        assert json.loads(answer.body) == {"error": "invalid_request"}
        assert answer.pulled <= DEFAULT_LIMIT + CHUNK_BYTES
        assert built.store.profiles == []
        assert built.sent == []

    async def test_refuses_a_declared_content_length_without_reading(self) -> None:
        built = build()
        answer = await call_asgi(
            built.routes.asgi(),
            "/auth/signup",
            padded_sign_up(DEFAULT_LIMIT * 4),
            content_type="application/json",
            content_length=True,
        )
        assert answer.status == 413
        assert answer.pulled == 0
        assert built.store.profiles == []

    async def test_signs_up_with_a_body_of_exactly_the_default_limit(self) -> None:
        built = build()
        answer = await call_asgi(
            built.routes.asgi(),
            "/auth/signup",
            padded_sign_up(DEFAULT_LIMIT),
            content_type="application/json",
        )
        assert answer.status == 200
        assert len(built.store.profiles) == 1

    async def test_refuses_a_body_one_byte_over_a_configured_limit(self) -> None:
        built = build(max_body_bytes=1024)
        at_limit = await built.post("/auth/signup", padded_sign_up(1024), "application/json")
        assert at_limit.status == 200
        over = await built.post("/auth/signup", padded_sign_up(1025), "application/json")
        assert (over.status, body_of(over)) == (413, {"error": "invalid_request"})
        assert len(built.store.profiles) == 1

    async def test_puts_the_routes_in_front_of_an_app(self) -> None:
        built = build()
        reached: list[str] = []

        async def inner(scope: Any, receive: Any, send: Any) -> None:
            del receive
            reached.append(scope["path"])
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        app = built.routes.asgi(inner)
        signed = await call_asgi(
            app, "/auth/signup", padded_sign_up(100), content_type="application/json"
        )
        assert signed.status == 200
        other = await call_asgi(app, "/elsewhere", b"x", content_type="text/plain")
        assert other.status == 204
        big = await call_asgi(
            app, "/auth/signin", b"a" * (DEFAULT_LIMIT + 1), content_type="application/json"
        )
        assert big.status == 413
        assert reached == ["/elsewhere"]
        missing = await call_asgi(built.routes.asgi(), "/elsewhere", b"", content_type="text/plain")
        assert missing.status == 404

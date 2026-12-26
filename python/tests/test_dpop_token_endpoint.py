"""Ported from ``typescript/src/server/dpop-token-endpoint.test.ts``."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Any

import pytest

from udibo.oauth2 import AuthorizationCode, Client, Secret, Token, User
from udibo.oauth2.errors import InvalidDpopProofError
from udibo.oauth2.http import Request
from udibo.oauth2.models import TokenConfirmation
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge
from udibo.oauth2.server import (
    AuthenticatedClient,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    ClientCredentialsGrant,
    DpopNonceOptions,
    DpopOptions,
    MemoryDpopReplayStore,
    PasswordGrant,
    RefreshTokenGrant,
    StaticSigningKeyProvider,
    TokenExchangeGrant,
    TokenRequest,
    TokenRequestBinding,
    generate_signing_key,
    jwt_token_generator,
    verify_jwt,
)
from udibo.oauth2.server.client_authentication import authenticate_request_client
from udibo.oauth2.server.grants.grant import GenerateTokenRequest, generate_token
from udibo.oauth2.server.grants.token_exchange import ACCESS_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE
from udibo.oauth2.testing import ManualClock

from ._server_fixtures import (
    PassThrough,
    basic_auth_header,
    body_of,
    create_test_services,
    form_request,
    get_request,
    header,
    returning,
)
from .test_dpop_proof import NOW, ProofKey, ath, create_proof, generate_proof_key

ISSUER = "https://auth.example.com"
HTU = f"{ISSUER}/token"
USER = User(id="user-1", username="ada")
GRANTS = (
    "authorization_code",
    "password",
    "refresh_token",
    "client_credentials",
    TOKEN_EXCHANGE_GRANT_TYPE,
    "custom",
)
APP = Client(id="app", grants=GRANTS)
MOBILE = Client(id="mobile", grants=GRANTS)
MACHINE = Client(id="machine", grants=GRANTS)
STRICT = Client(id="strict", grants=GRANTS, dpop_bound_access_tokens=True)
PASSWORD = {"grant_type": "password", "username": "ada", "password": "password"}
_UNSET: Any = object()


class UnbindingGrant:
    """An extension grant that issues tokens without the request's binding."""

    grant_type = "custom"
    issues_id_token = True
    issued_token_type = None
    singleton_parameters: tuple[str, ...] = ()
    required_services: dict[str, tuple[str, ...]] = {}  # noqa: RUF012 - read-only

    def __init__(self, clock: ManualClock) -> None:
        self._clock = clock

    async def authenticate_client(
        self, token_request: TokenRequest, services: Any, /
    ) -> AuthenticatedClient[Client]:
        return await authenticate_request_client(
            token_request.request, token_request.body, services.client_service
        )

    async def token(
        self,
        _token_request: TokenRequest,
        services: Any,
        client: AuthenticatedClient[Client],
        _binding: TokenRequestBinding | None,
        /,
    ) -> Token[Client, Any]:
        token = await generate_token(
            allow_refresh_token=False,
            clock=self._clock,
            token_policy=services.token_policy,
            token_generator=services.token_generator,
            request=GenerateTokenRequest(client=client.client),
        )
        saved: Token[Client, Any] = await services.token_service.save(token)
        return saved


@dataclass
class Response:
    status: int
    body: dict[str, Any]
    headers: tuple[tuple[str, str], ...]

    def header(self, name: str) -> str | None:
        return next((value for key, value in self.headers if key == name.lower()), None)


@dataclass
class Setup:
    server: AuthorizationServer[Client, User]
    token_service: Any
    code_service: Any
    clock: ManualClock

    async def post(
        self,
        fields: dict[str, str],
        client: Client,
        key: ProofKey | None = None,
        claims: dict[str, object] | None = None,
    ) -> Response:
        headers = {} if client is MOBILE else basic_auth_header(client.id, f"{client.id}-secret")
        if key is not None:
            headers["dpop"] = create_proof(key, {"htm": "POST", "htu": HTU, **(claims or {})})
        if client is MOBILE:
            fields = {**fields, "client_id": MOBILE.id}
        response = await self.server.handle_token_request(form_request(HTU, fields, headers))
        return Response(response.status, body_of(response), response.headers)


async def setup(
    *,
    dpop: DpopOptions | None = _UNSET,
    issuer: str | None = ISSUER,
    token_service: Callable[[Any], Any] | None = None,
    token_generator: Any = None,
    **server_options: Any,
) -> Setup:
    test = create_test_services(ManualClock(NOW))
    await test.user_service.add(USER, "password")
    await test.client_service.add(APP, "app-secret", USER.id)
    await test.client_service.add(MOBILE)
    await test.client_service.add(MACHINE, "machine-secret")
    await test.client_service.add(STRICT, "strict-secret", USER.id)
    store = token_service(test.token_service) if token_service else test.token_service
    extra: dict[str, Any] = {} if token_generator is None else {"token_generator": token_generator}
    services = test.services(token_service=store, user_service=test.user_service, **extra)

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=services, issuer=issuer)

    if dpop is _UNSET:
        dpop = DpopOptions(replay_store=MemoryDpopReplayStore(clock=test.clock))
    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        clock=test.clock,
        grants=AuthorizationServerGrants(
            authorization_code=AuthorizationCodeGrant(allow_refresh_token=True, clock=test.clock),
            password=PasswordGrant(allow_refresh_token=True, clock=test.clock),
            refresh_token=RefreshTokenGrant(clock=test.clock),
            client_credentials=ClientCredentialsGrant(clock=test.clock),
            token_exchange=TokenExchangeGrant(clock=test.clock),
            extra=(UnbindingGrant(test.clock),),
        ),
        dpop=dpop,
        **server_options,
    )
    return Setup(server, test.token_service, test.authorization_code_service, test.clock)


def jkt_of(key: ProofKey) -> TokenConfirmation:
    return TokenConfirmation(jkt=key.jkt)


class Recorder:
    """Wraps a token store method, recording each call's arguments."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []

    def wrap(self, method: Callable[..., Any]) -> Callable[..., Any]:
        async def recorded(*args: Any) -> Any:
            self.calls.append(args)
            return await method(*args)

        return recorded


async def test_emits_cnf_in_signed_access_tokens() -> None:
    signing_key = generate_signing_key()
    s = await setup(
        token_generator=jwt_token_generator(
            signing_keys=StaticSigningKeyProvider([signing_key]),
            issuer=ISSUER,
            clock=ManualClock(NOW),
            user_claims=returning({"cnf": {"jkt": "forged"}}),
        )
    )
    key = generate_proof_key()
    bound = await s.post(PASSWORD, APP, key)
    unbound = await s.post(PASSWORD, APP)
    claims = verify_jwt(bound.body["access_token"], signing_key.public_jwk, clock=ManualClock(NOW))
    assert claims is not None
    assert claims["cnf"] == {"jkt": key.jkt}
    bearer = verify_jwt(
        unbound.body["access_token"], signing_key.public_jwk, clock=ManualClock(NOW)
    )
    assert bearer is not None
    assert "cnf" not in bearer


class TestDpopAtTheTokenEndpoint:
    async def test_binds_the_tokens_of_a_request_with_a_valid_proof_to_its_key(self) -> None:
        s = await setup()
        key = generate_proof_key()
        response = await s.post(PASSWORD, APP, key)
        assert response.status == 200, response.body
        assert response.body["token_type"] == "DPoP"
        stored = await s.token_service.get_token(response.body["access_token"])
        assert stored.confirmation == jkt_of(key)
        refresh = await s.token_service.get_refresh_token(response.body["refresh_token"])
        assert refresh.confirmation == jkt_of(key)

    async def test_leaves_a_request_without_a_proof_unchanged(self) -> None:
        s = await setup()
        response = await s.post(PASSWORD, APP)
        assert response.status == 200
        assert response.body["token_type"] == "Bearer"
        stored = await s.token_service.get_token(response.body["access_token"])
        assert stored.confirmation is None

    async def test_checks_htu_against_the_configured_token_endpoint_not_the_requests_host(
        self,
    ) -> None:
        s = await setup()
        response = await s.post(
            PASSWORD, APP, generate_proof_key(), {"htu": "http://localhost/token"}
        )
        assert response.status == 400
        assert response.body["error"] == "invalid_dpop_proof"

    async def test_refuses_a_replayed_proof(self) -> None:
        s = await setup()
        proof = create_proof(generate_proof_key(), {"htm": "POST", "htu": HTU})

        async def send() -> Any:
            return await s.server.handle_token_request(
                form_request(
                    HTU, PASSWORD, {**basic_auth_header(APP.id, "app-secret"), "dpop": proof}
                )
            )

        assert (await send()).status == 200
        replayed = await send()
        assert replayed.status == 400
        assert body_of(replayed)["error"] == "invalid_dpop_proof"

    async def test_ignores_a_dpop_header_when_the_server_has_no_dpop_option(self) -> None:
        s = await setup(dpop=None)
        response = await s.post(PASSWORD, APP, generate_proof_key(), {"htu": "wrong"})
        assert response.body["token_type"] == "Bearer"
        stored = await s.token_service.get_token(response.body["access_token"])
        assert stored.confirmation is None

    async def test_binds_client_credentials_tokens(self) -> None:
        s = await setup()
        key = generate_proof_key()
        response = await s.post({"grant_type": "client_credentials"}, APP, key)
        assert response.body["token_type"] == "DPoP"
        stored = await s.token_service.get_token(response.body["access_token"])
        assert stored.confirmation == jkt_of(key)


class TestAClientRegisteredWithDpopBoundAccessTokens:
    async def test_is_refused_a_token_without_a_proof(self) -> None:
        s = await setup()
        response = await s.post(PASSWORD, STRICT)
        assert response.status == 400
        assert response.body["error"] == "invalid_dpop_proof"

    async def test_gets_a_bound_token_with_a_proof(self) -> None:
        s = await setup()
        response = await s.post(PASSWORD, STRICT, generate_proof_key())
        assert response.body["token_type"] == "DPoP"

    async def test_is_refused_and_the_token_revoked_when_the_grant_does_not_bind(self) -> None:
        revoke = Recorder()
        s = await setup(
            token_service=lambda store: PassThrough(store, revoke=revoke.wrap(store.revoke))
        )
        response = await s.post({"grant_type": "custom"}, STRICT, generate_proof_key())
        assert response.status == 500
        assert response.body["error"] == "server_error"
        assert len(revoke.calls) == 1

    async def test_is_a_server_error_when_the_server_has_no_dpop_option(self) -> None:
        s = await setup(dpop=None)
        response = await s.post(PASSWORD, STRICT)
        assert response.status == 500
        assert response.body["error"] == "server_error"


async def test_is_a_server_error_when_no_token_endpoint_url_resolves() -> None:
    s = await setup(issuer=None)
    response = await s.post(PASSWORD, APP)
    assert response.status == 500
    assert response.body["error"] == "server_error"


async def test_logs_and_still_refuses_when_revoking_an_unbound_token_fails(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def revoke(*_args: object) -> bool:
        raise RuntimeError("store down")

    s = await setup(token_service=lambda store: PassThrough(store, revoke=revoke))
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.server"):
        response = await s.post({"grant_type": "custom"}, STRICT, generate_proof_key())
    assert response.status == 500
    records = [r for r in caplog.records if "refused for its DPoP binding" in r.getMessage()]
    assert len(records) == 1
    assert records[0].exc_info is not None
    assert str(records[0].exc_info[1]) == "store down"


async def test_gives_an_ordinary_client_a_bearer_token_from_a_grant_that_does_not_bind() -> None:
    s = await setup()
    response = await s.post({"grant_type": "custom"}, APP, generate_proof_key())
    assert response.status == 200
    assert response.body["token_type"] == "Bearer"


async def test_refuses_and_revokes_a_token_whose_store_drops_the_binding() -> None:
    saved = Recorder()

    def wrap(store: Any) -> Any:
        async def get_token(access_token: str, /) -> Any:
            token = await store.get_token(access_token)
            return None if token is None else replace(token, confirmation=None)

        return PassThrough(
            store, get_token=get_token, save_refresh_token=saved.wrap(store.save_refresh_token)
        )

    s = await setup(token_service=wrap)
    response = await s.post(PASSWORD, APP, generate_proof_key())
    assert response.status == 500
    assert response.body["error"] == "server_error"
    assert len(saved.calls) == 1
    assert await s.token_service.get_token(saved.calls[0][0].access_token.expose()) is None


async def test_refuses_and_revokes_a_token_whose_refresh_token_read_drops_the_binding() -> None:
    saved = Recorder()

    def wrap(store: Any) -> Any:
        async def get_refresh_token(refresh_token: str, /) -> Any:
            token = await store.get_refresh_token(refresh_token)
            return None if token is None else replace(token, confirmation=None)

        return PassThrough(
            store,
            get_refresh_token=get_refresh_token,
            save_refresh_token=saved.wrap(store.save_refresh_token),
        )

    s = await setup(token_service=wrap)
    response = await s.post(PASSWORD, MOBILE, generate_proof_key())
    assert response.status == 500
    assert len(saved.calls) == 1
    assert await s.token_service.get_token(saved.calls[0][0].access_token.expose()) is None


@pytest.mark.parametrize("grant_type", ["authorization_code", "refresh_token"])
async def test_is_an_invalid_grant_when_a_replay_revokes_the_token_before_the_read_back(
    grant_type: str, caplog: pytest.LogCaptureFixture
) -> None:
    replays: list[Callable[[], Any]] = []
    issued: list[str] = []
    replayed: list[Response] = []

    def wrap(store: Any) -> Any:
        async def get_token(access_token: str, /) -> Any:
            if replays:
                send = replays.pop()
                issued.append(access_token)
                replayed.append(await send())
            return await store.get_token(access_token)

        return PassThrough(store, get_token=get_token)

    s = await setup(token_service=wrap)
    key = generate_proof_key()
    if grant_type == "refresh_token":
        first = await s.post(PASSWORD, MOBILE, key)
        fields = {"refresh_token": first.body["refresh_token"]}
    else:
        verifier = generate_code_verifier()
        await s.code_service.save(
            AuthorizationCode(
                code=Secret("code"),
                expires_at=s.clock.now() + timedelta(minutes=1),
                client=MOBILE,
                user=USER,
                challenge=s256_challenge(verifier),
                challenge_method="S256",
                dpop_jkt=key.jkt,
            )
        )
        fields = {"code": "code", "code_verifier": verifier}

    async def send() -> Response:
        return await s.post({"grant_type": grant_type, **fields}, MOBILE, key)

    replays.append(send)
    with caplog.at_level(logging.WARNING, logger="udibo.oauth2.server"):
        original = await send()
    assert [r.body["error"] for r in replayed] == ["invalid_grant"]
    assert original.status == 400
    assert original.body["error"] == "invalid_grant"
    assert "access_token" not in original.body
    assert await s.token_service.get_token(issued[0]) is None
    assert len([r for r in caplog.records if "gone when read back" in r.getMessage()]) == 1


@pytest.mark.parametrize(
    ("kept", "status", "error"),
    [("refresh", 500, "server_error"), ("access", 400, "invalid_grant")],
)
async def test_revokes_a_refreshed_pair_of_which_only_one_token_is_stored(
    kept: str, status: int, error: str
) -> None:
    rotated = Recorder()
    revoke = Recorder()

    def wrap(store: Any) -> Any:
        async def get_token(access_token: str, /) -> Any:
            if rotated.calls and kept == "refresh":
                return None
            return await store.get_token(access_token)

        async def get_refresh_token(refresh_token: str, /) -> Any:
            token = await store.get_refresh_token(refresh_token)
            if not rotated.calls or token is None:
                return token
            return None if kept == "access" else replace(token, confirmation=None)

        return PassThrough(
            store,
            get_token=get_token,
            get_refresh_token=get_refresh_token,
            rotate=rotated.wrap(store.rotate),
            revoke=revoke.wrap(store.revoke),
        )

    s = await setup(token_service=wrap)
    key = generate_proof_key()
    first = await s.post(PASSWORD, MOBILE, key)
    refresh = {"grant_type": "refresh_token", "refresh_token": first.body["refresh_token"]}
    response = await s.post(refresh, MOBILE, key)
    assert response.status == status
    assert response.body["error"] == error
    assert len(revoke.calls) == 1


async def test_is_a_server_error_when_the_store_loses_a_token_no_replay_can_revoke() -> None:
    async def get_token(_access_token: str, /) -> None:
        return None

    s = await setup(token_service=lambda store: PassThrough(store, get_token=get_token))
    response = await s.post({"grant_type": "client_credentials"}, APP, generate_proof_key())
    assert response.status == 500
    assert response.body["error"] == "server_error"


class TestRefresh:
    async def issued(self, client: Client, key: ProofKey) -> tuple[Setup, str]:
        s = await setup()
        response = await s.post(PASSWORD, client, key)
        return s, response.body["refresh_token"]

    async def test_requires_a_public_clients_proof_from_the_same_key(self) -> None:
        key = generate_proof_key()
        s, refresh_token = await self.issued(MOBILE, key)
        refresh = {"grant_type": "refresh_token", "refresh_token": refresh_token}
        for presented in (None, generate_proof_key()):
            response = await s.post(refresh, MOBILE, presented)
            assert response.status == 400
            assert response.body["error"] == "invalid_grant"
        response = await s.post(refresh, MOBILE, key)
        assert response.status == 200
        assert response.body["token_type"] == "DPoP"

    async def test_lets_a_confidential_client_refresh_without_a_proof_or_with_a_new_key(
        self,
    ) -> None:
        s, refresh_token = await self.issued(APP, generate_proof_key())
        unbound = await s.post({"grant_type": "refresh_token", "refresh_token": refresh_token}, APP)
        assert unbound.body["token_type"] == "Bearer"
        following = generate_proof_key()
        rebound = await s.post(
            {"grant_type": "refresh_token", "refresh_token": unbound.body["refresh_token"]},
            APP,
            following,
        )
        assert rebound.body["token_type"] == "DPoP"
        stored = await s.token_service.get_token(rebound.body["access_token"])
        assert stored.confirmation == jkt_of(following)


class TestTokenExchange:
    async def test_is_an_invalid_grant_when_the_subject_is_revoked_before_the_read_back(
        self,
    ) -> None:
        subject: list[str] = []
        reads: list[str] = []

        def wrap(store: Any) -> Any:
            async def get_token(access_token: str, /) -> Any:
                if subject:
                    reads.append(access_token)
                    if len(reads) == 3:
                        await store.revoke(subject[0], "access_token")
                return await store.get_token(access_token)

            return PassThrough(store, get_token=get_token)

        s = await setup(token_service=wrap)
        key = generate_proof_key()
        subject.append((await s.post(PASSWORD, APP, key)).body["access_token"])
        fields = {
            "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
            "subject_token": subject[0],
            "subject_token_type": ACCESS_TOKEN_TYPE,
        }
        response = await s.post(fields, APP, key)
        assert len(reads) == 3
        assert response.status == 400
        assert response.body["error"] == "invalid_grant"

    async def exchange_setup(self) -> tuple[Setup, ProofKey, str]:
        s = await setup()
        subject_key = generate_proof_key()
        subject = await s.post(PASSWORD, APP, subject_key)
        return s, subject_key, subject.body["access_token"]

    async def test_refuses_a_bound_subject_token_without_a_proof_from_its_key(self) -> None:
        s, _, subject_token = await self.exchange_setup()
        fields = {
            "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
            "subject_token": subject_token,
            "subject_token_type": ACCESS_TOKEN_TYPE,
        }
        for key in (None, generate_proof_key()):
            response = await s.post(fields, APP, key)
            assert response.status == 400
            assert response.body["error"] == "invalid_request"

    async def test_binds_the_exchanged_token_to_the_requests_proof_key(self) -> None:
        s, subject_key, subject_token = await self.exchange_setup()
        response = await s.post(
            {
                "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
                "subject_token": subject_token,
                "subject_token_type": ACCESS_TOKEN_TYPE,
            },
            APP,
            subject_key,
        )
        assert response.status == 200, response.body
        assert response.body["token_type"] == "DPoP"
        stored = await s.token_service.get_token(response.body["access_token"])
        assert stored.confirmation == jkt_of(subject_key)

    async def test_refuses_a_bound_actor_token_without_a_proof_from_its_key(self) -> None:
        s = await setup()
        subject = await s.post(PASSWORD, MOBILE)
        actor_key = generate_proof_key()
        actor = await s.post({"grant_type": "client_credentials"}, APP, actor_key)
        fields = {
            "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
            "subject_token": subject.body["access_token"],
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "actor_token": actor.body["access_token"],
            "actor_token_type": ACCESS_TOKEN_TYPE,
        }
        refused = await s.post(fields, APP, generate_proof_key())
        assert refused.body["error"] == "invalid_request"
        accepted = await s.post(fields, APP, actor_key)
        assert accepted.status == 200, accepted.body


def issue_nonce() -> str:
    return "server-nonce"


def check_nonce(value: str) -> bool:
    return value == "server-nonce"


class TestNonces:
    async def test_asks_for_the_server_nonce_then_accepts_a_proof_carrying_it(self) -> None:
        s = await setup(
            dpop=DpopOptions(
                replay_store=MemoryDpopReplayStore(clock=ManualClock(NOW)),
                nonce=DpopNonceOptions(issue=issue_nonce, check=check_nonce),
            )
        )
        key = generate_proof_key()
        first = await s.post(PASSWORD, APP, key)
        assert first.status == 400
        assert first.body["error"] == "use_dpop_nonce"
        assert first.header("dpop-nonce") == "server-nonce"
        retried = await s.post(PASSWORD, APP, key, {"nonce": first.header("dpop-nonce")})
        assert retried.body["token_type"] == "DPoP"

    async def test_lets_the_required_hook_exempt_a_client(self) -> None:
        asked: list[object] = []

        def required(client: object) -> bool:
            asked.append(client)
            return not (isinstance(client, Client) and client.id == "app")

        s = await setup(
            dpop=DpopOptions(
                replay_store=MemoryDpopReplayStore(clock=ManualClock(NOW)),
                nonce=DpopNonceOptions(issue=issue_nonce, check=check_nonce, required=required),
            )
        )
        response = await s.post(PASSWORD, APP, generate_proof_key())
        assert response.body["token_type"] == "DPoP"
        assert any(isinstance(client, Client) and client.id == "app" for client in asked)


class TestIntrospection:
    async def introspect(self, s: Setup, token: str) -> dict[str, Any]:
        response = await s.server.handle_introspection_request(
            form_request(
                "http://localhost/introspect",
                {"token": token},
                basic_auth_header(APP.id, "app-secret"),
            )
        )
        result: dict[str, Any] = body_of(response)
        return result

    async def test_reports_a_bound_tokens_key_and_dpop_type_and_drops_a_forged_cnf(self) -> None:
        def forged(_token: object) -> dict[str, object]:
            return {"cnf": {"jkt": "forged"}}

        s = await setup(introspection_claims=forged)
        key = generate_proof_key()
        bound = await self.introspect(s, (await s.post(PASSWORD, APP, key)).body["access_token"])
        bearer = await self.introspect(s, (await s.post(PASSWORD, APP)).body["access_token"])
        machine = await self.introspect(
            s, (await s.post({"grant_type": "client_credentials"}, MACHINE)).body["access_token"]
        )
        assert bound["token_type"] == "DPoP"
        assert bound["cnf"] == {"jkt": key.jkt}
        assert bearer["token_type"] == "Bearer"
        assert "cnf" not in bearer
        assert machine["active"] is True
        assert "sub" not in machine
        assert "cnf" not in machine


async def test_advertises_es256_proofs_in_metadata_only_when_dpop_is_configured() -> None:
    async def metadata(dpop: DpopOptions | None) -> dict[str, Any]:
        s = await setup(dpop=dpop)
        response = await s.server.handle_metadata_request(
            get_request(f"{ISSUER}/.well-known/oauth-authorization-server")
        )
        assert header(response, "content-type") is not None
        result: dict[str, Any] = body_of(response)
        return result

    configured = await metadata(DpopOptions(replay_store=MemoryDpopReplayStore()))
    assert configured["dpop_signing_alg_values_supported"] == ["ES256"]
    assert "dpop_signing_alg_values_supported" not in await metadata(None)


class TestDpopAtTheAuthorizationServer:
    @staticmethod
    async def issue_bound_token() -> tuple[Setup, ProofKey, str]:
        s = await setup(signing_keys=StaticSigningKeyProvider([generate_signing_key()]))
        key = generate_proof_key()
        response = await s.post({**PASSWORD, "scope": "openid"}, APP, key)
        assert response.body["token_type"] == "DPoP"
        return s, key, response.body["access_token"]

    @staticmethod
    def bound_request(
        key: ProofKey, access_token: str, url: str, htu: str, scheme: str = "DPoP"
    ) -> Request:
        proof = create_proof(key, {"htm": "GET", "htu": htu, "ath": ath(access_token)})
        return get_request(url, {"authorization": f"{scheme} {access_token}", "dpop": proof})

    async def test_accepts_a_bound_token_at_userinfo_with_a_proof_naming_the_userinfo_url(
        self,
    ) -> None:
        s, key, token = await self.issue_bound_token()
        response = await s.server.handle_userinfo_request(
            self.bound_request(key, token, "http://localhost/userinfo", f"{ISSUER}/userinfo")
        )
        assert response.status == 200
        assert body_of(response)["sub"] == USER.id

    @pytest.mark.parametrize("htu", [HTU, f"{ISSUER}/api/orders", "http://localhost/userinfo"])
    async def test_refuses_a_proof_at_userinfo_naming_another_url(self, htu: str) -> None:
        s, key, token = await self.issue_bound_token()
        response = await s.server.handle_userinfo_request(
            self.bound_request(key, token, "http://localhost/userinfo", htu)
        )
        assert response.status == 401
        assert "DPoP" in (header(response, "www-authenticate") or "")

    async def test_refuses_a_bound_token_sent_with_the_bearer_scheme_at_userinfo(self) -> None:
        s, key, token = await self.issue_bound_token()
        response = await s.server.handle_userinfo_request(
            self.bound_request(key, token, f"{ISSUER}/userinfo", f"{ISSUER}/userinfo", "Bearer")
        )
        assert response.status == 401

    async def test_binds_a_proof_on_a_protected_route_to_that_route_not_userinfo(self) -> None:
        s, key, token = await self.issue_bound_token()
        route = f"{ISSUER}/api/orders"
        authenticated = await s.server.resource_server.authenticate(
            self.bound_request(key, token, route, route)
        )
        assert authenticated.user is not None
        assert authenticated.user.id == USER.id
        with pytest.raises(InvalidDpopProofError, match="DPoP proof htu does not match"):
            await s.server.resource_server.authenticate(
                self.bound_request(key, token, route, f"{ISSUER}/userinfo")
            )

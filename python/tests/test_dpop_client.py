"""DirectClient with DPoP, and the client's other options.

Ported from typescript/src/client/dpop-client.test.ts and client-options.test.ts.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from tests._fake_auth_server import (
    DEVICE_URL,
    INTROSPECT_URL,
    ISSUER,
    JWKS_URL,
    NOW,
    REVOKE_URL,
    TOKEN_URL,
    USERINFO_URL,
    FakeAuthServer,
    form_of,
    json_response,
)
from udibo.oauth2._crypto.jose import jwk_thumbprint
from udibo.oauth2.client import (
    AuthorizationServerEndpoints,
    DirectClient,
    DpopKey,
    DpopProofClaims,
    MemoryRefreshTokenStorage,
    PrivateNetworkRefusedError,
    create_dpop_proof,
    generate_dpop_key,
)
from udibo.oauth2.errors import InvalidGrantError, ServerError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server.dpop import (
    DpopNonceOptions,
    DpopOptions,
    DpopProofTarget,
    MemoryDpopReplayStore,
    verify_dpop_proof,
)
from udibo.oauth2.testing import ManualClock

ENDPOINTS = AuthorizationServerEndpoints(
    token=TOKEN_URL,
    revocation=REVOKE_URL,
    introspection=INTROSPECT_URL,
    device_authorization=DEVICE_URL,
    user_info=USERINFO_URL,
    jwks=JWKS_URL,
)
API = "https://api.example.com/notes"


def dpop_options(clock: ManualClock, nonce: DpopNonceOptions | None = None) -> DpopOptions:
    return DpopOptions(replay_store=MemoryDpopReplayStore(clock=clock), nonce=nonce, clock=clock)


def make_client(server: FakeAuthServer, **options: Any) -> DirectClient:
    options.setdefault("client_id", server.client_id)
    if server.client_secret is not None:
        options.setdefault("client_secret", server.client_secret)
    options.setdefault("endpoints", ENDPOINTS)
    options.setdefault("expected_issuer", ISSUER)
    options.setdefault("refresh_token_storage", MemoryRefreshTokenStorage())
    options.setdefault("clock", ManualClock(NOW))
    return DirectClient(transport=server, **options)


class BindingServer(FakeAuthServer):
    """Binds every token to the proof's key and checks it at the API and UserInfo."""

    def __init__(self, clock: ManualClock, **kwargs: Any) -> None:
        super().__init__(token_type="DPoP", **kwargs)
        self.clock = clock
        self.bound: dict[str, str] = {}
        self.refresh_bound: dict[str, str] = {}
        self.options = dpop_options(clock)

    async def send(self, request: Request, limits: Any, /) -> Response:
        self.requests.append(request)
        path = request.url.split("/", 3)[3]
        if path == "token":
            proof = await verify_dpop_proof(
                request.headers, DpopProofTarget(method="POST", url=request.url), self.options
            )
            assert proof is not None
            form = form_of(request)
            if (
                form.get("grant_type") == "refresh_token"
                and self.refresh_bound.get(form["refresh_token"]) != proof.jkt
            ):
                return json_response(400, {"error": "invalid_grant"})
            response = self._token(request)
            body = json.loads(response.body)
            if "access_token" in body:
                self.bound[body["access_token"]] = proof.jkt
                if "refresh_token" in body:
                    self.refresh_bound[body["refresh_token"]] = proof.jkt
            return response
        scheme, _, token = (request.header("authorization") or "").partition(" ")
        proof = await verify_dpop_proof(
            request.headers,
            DpopProofTarget(method=request.method, url=request.url, access_token=token),
            self.options,
        )
        if scheme != "DPoP" or proof is None or self.bound.get(token) != proof.jkt:
            return Response(
                status=401, headers=(("www-authenticate", 'DPoP error="invalid_token"'),)
            )
        if path == "userinfo":
            return json_response(200, {"sub": "user-1"})
        return Response(status=200, body=b"ok")


async def test_signs_a_proof_a_server_verifies() -> None:
    clock = ManualClock(NOW)
    key = generate_dpop_key()
    proof = create_dpop_proof(
        key,
        DpopProofClaims(method="get", url=f"{API}?page=2#frag", access_token="token", nonce="n1"),
        clock=clock,
    )
    verified = await verify_dpop_proof(
        [("dpop", proof)],
        DpopProofTarget(method="GET", url=API, access_token="token", nonce_required=True),
        dpop_options(clock, DpopNonceOptions(issue=lambda: "n2", check=lambda n: n == "n1")),
    )
    assert verified is not None
    assert verified.jkt == jwk_thumbprint(dict(key.public_jwk))
    assert set(key.public_jwk) == {"kty", "crv", "x", "y"}


def test_dpop_key_checks() -> None:
    with pytest.raises(TypeError, match="P-256"):
        DpopKey(ec.generate_private_key(ec.SECP384R1()))
    key = generate_dpop_key()
    assert "private_key" not in repr(key)
    with pytest.raises(TypeError):
        key.public_jwk["x"] = "y"  # type: ignore[index]
    with pytest.raises(ValueError, match="absolute URL"):
        create_dpop_proof(key, DpopProofClaims(method="GET", url="/relative"))


async def test_binds_a_client_credentials_token_to_the_given_key() -> None:
    clock = ManualClock(NOW)
    server = BindingServer(clock, client_secret="s")
    key = generate_dpop_key()
    client = make_client(server, dpop=key, clock=clock)
    assert client.uses_dpop
    tokens = await client.get_client_credentials_token()
    assert tokens.token_type == "DPoP"
    assert server.bound[tokens.access_token.expose()] == jwk_thumbprint(dict(key.public_jwk))


async def test_sends_a_bound_token_with_a_proof_for_each_request() -> None:
    clock = ManualClock(NOW)
    server = BindingServer(clock, client_secret="s")
    client = make_client(server, dpop=True, clock=clock)
    tokens = await client.get_client_credentials_token()
    for _ in range(2):
        response = await client.fetch(Request(method="GET", url=API))
        assert response.status == 200
    api = [r for r in server.requests if r.url == API]
    assert all(r.header("authorization") == f"DPoP {tokens.access_token.expose()}" for r in api)
    assert api[0].header("dpop") != api[1].header("dpop")


async def test_nonce_round_trip_with_a_scripted_server() -> None:
    clock = ManualClock(NOW)
    server = FakeAuthServer(token_type="DPoP", client_secret="s")
    calls = 0

    def token(request: Request) -> Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return json_response(400, {"error": "use_dpop_nonce"}, {"dpop-nonce": "n1"})
        return server._token(request)  # pyright: ignore[reportPrivateUsage]

    server.override("/token", token)
    client = make_client(server, dpop=True, clock=clock)
    await client.get_client_credentials_token()
    await client.get_client_credentials_token()
    proofs = [r.header("dpop") for r in server.requests_to("/token")]
    assert len(proofs) == 3
    payloads = [client.decode_id_token(p or "") for p in proofs]
    assert "nonce" not in payloads[0]
    assert payloads[1]["nonce"] == "n1"
    assert payloads[2]["nonce"] == "n1"
    assert payloads[0]["htm"] == "POST"
    assert payloads[0]["htu"] == TOKEN_URL
    assert "ath" not in payloads[0]
    assert payloads[0]["jti"] != payloads[1]["jti"]


async def test_resource_request_retries_once_with_the_nonce() -> None:
    clock = ManualClock(NOW)
    server = FakeAuthServer(token_type="DPoP", client_secret="s")
    attempts = 0

    def api(request: Request) -> Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return Response(
                status=401,
                headers=(
                    ("www-authenticate", 'DPoP error="use_dpop_nonce"'),
                    ("dpop-nonce", "api-nonce"),
                ),
            )
        return Response(status=200)

    server.override("/notes", api)
    client = make_client(server, dpop=True, clock=clock)
    await client.get_client_credentials_token()
    response = await client.fetch(Request(method="POST", url=API, body=b"x"))
    assert response.status == 200
    proofs = [client.decode_id_token(r.header("dpop") or "") for r in server.requests_to("/notes")]
    assert "nonce" not in proofs[0]
    assert proofs[1]["nonce"] == "api-nonce"
    assert proofs[1]["htm"] == "POST"
    assert "ath" in proofs[1]
    # A nonce for one origin is not sent to another.
    token_proof = client.decode_id_token(server.requests_to("/token")[-1].header("dpop") or "")
    assert "nonce" not in token_proof


async def test_refreshes_a_bound_refresh_token_with_the_same_key() -> None:
    clock = ManualClock(NOW)
    server = BindingServer(clock)
    refresh = MemoryRefreshTokenStorage()
    key = generate_dpop_key()
    client = make_client(server, dpop=key, clock=clock, refresh_token_storage=refresh)
    token = server.mint_refresh_token()
    server.refresh_bound[token] = jwk_thumbprint(dict(key.public_jwk))
    first = await client.exchange_refresh_token(token)
    assert first.refresh_token is not None
    await refresh.set(first.refresh_token)
    await client.refresh()
    other = make_client(server, dpop=True, clock=clock, refresh_token_storage=refresh)
    with pytest.raises(InvalidGrantError):
        await other.refresh()


async def test_reads_userinfo_with_a_bound_token_and_retries_a_rotated_nonce() -> None:
    clock = ManualClock(NOW)
    server = BindingServer(clock, client_secret="s")
    client = make_client(server, dpop=True, clock=clock)
    await client.get_client_credentials_token()
    assert (await client.get_user_info())["sub"] == "user-1"
    rotated = 0

    async def userinfo(request: Request) -> Response:
        nonlocal rotated
        rotated += 1
        if rotated == 1:
            return Response(
                status=401,
                headers=(
                    ("www-authenticate", 'DPoP error="use_dpop_nonce"'),
                    ("dpop-nonce", "fresh"),
                ),
            )
        assert client.decode_id_token(request.header("dpop") or "")["nonce"] == "fresh"
        return json_response(200, {"sub": "user-1"})

    server.override("/userinfo", userinfo)
    server.send = FakeAuthServer.send.__get__(server)  # type: ignore[method-assign]
    assert (await client.get_user_info())["sub"] == "user-1"
    assert rotated == 2


async def test_gives_the_headers_for_another_transport() -> None:
    clock = ManualClock(NOW)
    server = BindingServer(clock, client_secret="s")
    client = make_client(server, dpop=True, clock=clock)
    tokens = await client.get_client_credentials_token()
    headers = await client.get_authorization_headers(API, method="delete")
    assert headers["authorization"] == f"DPoP {tokens.access_token.expose()}"
    proof = await verify_dpop_proof(
        list(headers.items()),
        DpopProofTarget(method="DELETE", url=API, access_token=tokens.access_token.expose()),
        dpop_options(clock),
    )
    assert proof is not None


async def test_uses_bearer_when_the_server_does_not_bind() -> None:
    server = FakeAuthServer(client_secret="s")
    client = make_client(server, dpop=True)
    tokens = await client.get_client_credentials_token()
    assert tokens.token_type == "Bearer"
    assert server.requests_to("/token")[0].header("dpop") is not None
    headers = await client.get_authorization_headers(API)
    assert headers == {"authorization": f"Bearer {tokens.access_token.expose()}"}


async def test_sends_no_proof_without_the_option() -> None:
    server = FakeAuthServer(client_secret="s")
    await make_client(server).get_client_credentials_token()
    assert server.requests_to("/token")[0].header("dpop") is None


async def test_a_dpop_token_without_the_option_is_refused() -> None:
    server = FakeAuthServer(client_secret="s", token_type="DPoP")
    client = make_client(server)
    await client.get_client_credentials_token()
    with pytest.raises(ServerError, match="no `dpop` option"):
        await client.get_authorization_headers(API)


async def test_remembers_nonces_for_at_most_32_origins() -> None:
    server = FakeAuthServer(client_secret="s", token_type="DPoP")
    client = make_client(server, dpop=True)
    await client.get_client_credentials_token()
    for index in range(40):
        url = f"https://api{index}.example.com/x"
        server.override("/x", Response(status=200, headers=(("dpop-nonce", f"n{index}"),)))
        await client.fetch(Request(method="GET", url=url))
    nonces = client._dpop_nonces  # pyright: ignore[reportPrivateUsage]
    assert len(nonces) == 32
    assert "https://api39.example.com" in nonces
    assert "https://api0.example.com" not in nonces


# client_secret_post, timeouts and private networks -----------------------------


async def test_client_secret_post_reaches_every_endpoint() -> None:
    server = FakeAuthServer(client_secret="s3cret")
    client = make_client(server, token_endpoint_auth_method="client_secret_post")
    await client.get_client_credentials_token()
    await client.revoke("at")
    await client.introspect("at")
    await client.start_device_authorization()
    assert [r.url for r in server.requests] == [TOKEN_URL, REVOKE_URL, INTROSPECT_URL, DEVICE_URL]
    for request in server.requests:
        assert request.header("authorization") is None
        form = form_of(request)
        assert form["client_id"] == "app"
        assert form["client_secret"] == "s3cret"


async def test_private_userinfo_and_relative_fetch_are_refused() -> None:
    server = FakeAuthServer()
    client = make_client(
        server,
        endpoints=AuthorizationServerEndpoints(
            token=TOKEN_URL, user_info="https://[fd00::1]/userinfo"
        ),
        allow_private_network=False,
    )
    with pytest.raises(PrivateNetworkRefusedError, match="not an absolute URL"):
        await client.fetch(Request(method="GET", url="/things"))
    with pytest.raises(PrivateNetworkRefusedError):
        await client.get_user_info()
    assert server.requests == []


async def test_fetch_hands_redirects_back_unfollowed() -> None:
    server = FakeAuthServer()
    server.override("/notes", Response(status=302, headers=(("location", "http://10.0.0.1/"),)))
    response = await make_client(server, allow_private_network=False).fetch(
        Request(method="GET", url=API)
    )
    assert response.status == 302
    assert len(server.requests) == 1


def test_default_transport_follows_the_private_network_option() -> None:
    open_client = DirectClient(client_id="app", endpoints=ENDPOINTS, expected_issuer=ISSUER)
    closed_client = DirectClient(
        client_id="app", endpoints=ENDPOINTS, expected_issuer=ISSUER, allow_private_network=False
    )
    assert open_client._http()._allow_private_network is True  # type: ignore[attr-defined]  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue, reportUnknownMemberType]
    assert closed_client._http()._allow_private_network is False  # type: ignore[attr-defined]  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue, reportUnknownMemberType]

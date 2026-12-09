"""The ``idp dev`` server: the code flow, discovery, Host checks and signing keys."""

from __future__ import annotations

import dataclasses
import re

import pytest

from tests._idp import (
    PASSWORD,
    REDIRECT_URI,
    USERNAME,
    Browser,
    authorize_url,
    config_with,
    exchange_code,
    fetch,
    first_jwk,
    mint_tokens,
    path_of,
    post_form,
    query_of,
    raw_exchange,
    resolve,
    running_idp,
    sign_in,
)
from udibo.oauth2._crypto.jose import (
    export_signing_key_jwk,
    generate_signing_key,
    import_signing_key_jwk,
    verify_jwt,
)
from udibo.oauth2.cli._idp._config import (
    DevIdpClientConfig,
    DevIdpUserConfig,
    default_dev_idp_config,
)
from udibo.oauth2.cli._idp._server import start_dev_identity_provider
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge


class TestDevIdentityProvider:
    async def test_completes_the_authorization_code_flow_with_pkce_over_a_socket(self) -> None:
        async with running_idp() as idp:
            browser = Browser()
            verifier = generate_code_verifier()
            begin = authorize_url(idp, s256_challenge(verifier))

            login_page = await browser.fetch(begin)
            assert login_page.status == 200
            assert "text/html" in login_page.headers["content-type"]
            assert 'id="sign-in-form"' in login_page.text

            signed_in = await sign_in(browser, idp, begin)
            assert signed_in.status == 303

            authorized = await browser.fetch(resolve(idp, signed_in.location))
            assert authorized.status == 302
            redirect = authorized.location
            assert redirect.split("?")[0] == REDIRECT_URI
            params = query_of(redirect)
            assert params["state"] == "test-state"
            code = params["code"]

            tokens = await exchange_code(idp, code, verifier)
            assert tokens["access_token"]
            assert tokens["refresh_token"]
            claims = verify_jwt(tokens["id_token"], await first_jwk(idp))
            assert claims is not None
            assert claims["sub"] == "user-alice"
            assert claims["iss"] == idp.url
            assert claims["aud"] == "dev-client"
            assert claims["email"] == USERNAME

            userinfo = await fetch(
                f"{idp.url}/userinfo", headers={"authorization": f"Bearer {tokens['access_token']}"}
            )
            assert userinfo.status == 200
            assert userinfo.json()["preferred_username"] == USERNAME

    async def test_refuses_an_authorization_request_without_a_code_challenge_by_default(
        self,
    ) -> None:
        async with running_idp() as idp:
            browser = Browser()
            begin = authorize_url(idp, "unused", code_challenge=None, code_challenge_method=None)
            await sign_in(browser, idp, path_of(begin))

            authorized = await browser.fetch(begin)
            assert authorized.status == 302
            params = query_of(authorized.location)
            assert params["error"] == "invalid_request"
            assert "code" not in params

    async def test_completes_the_code_flow_without_pkce_when_require_pkce_is_false(self) -> None:
        async with running_idp(config=config_with(require_pkce=False)) as idp:
            browser = Browser()
            begin = authorize_url(idp, "unused", code_challenge=None, code_challenge_method=None)
            await sign_in(browser, idp, path_of(begin))

            authorized = await browser.fetch(begin)
            assert authorized.status == 302
            code = query_of(authorized.location)["code"]
            reply = await post_form(
                f"{idp.url}/token",
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": REDIRECT_URI,
                    "client_id": "dev-client",
                    "client_secret": "dev-secret",
                },
            )
            assert reply.status == 200
            assert reply.json()["id_token"]

    async def test_signs_in_from_the_seeded_user_button_without_a_password(self) -> None:
        async with running_idp() as idp:
            browser = Browser()
            begin = authorize_url(idp, s256_challenge(generate_code_verifier()))
            signed_in = await sign_in(browser, idp, begin, {"as": USERNAME})
            assert signed_in.status == 303
            authorized = await browser.fetch(resolve(idp, signed_in.location))
            assert authorized.status == 302
            assert query_of(authorized.location)["code"]

    async def test_re_renders_the_sign_in_page_with_an_error_on_a_bad_password(self) -> None:
        async with running_idp() as idp:
            reply = await sign_in(Browser(), idp, "/", {"username": USERNAME, "password": "wrong"})
            assert reply.status == 401
            assert 'id="sign-in-error"' in reply.text
            assert "Unknown username or password" in reply.text

    async def test_drops_the_session_on_logout(self) -> None:
        async with running_idp() as idp:
            browser = Browser()
            await sign_in(browser, idp, "/")
            logged_out = await browser.fetch(f"{idp.url}/logout")
            assert logged_out.status == 200
            retry = await browser.fetch(
                authorize_url(idp, s256_challenge(generate_code_verifier()))
            )
            assert retry.status == 200
            assert 'id="sign-in-form"' in retry.text

    async def test_serves_discovery_and_jwks_for_the_origin_the_request_arrived_on(self) -> None:
        async with running_idp() as idp:
            reply = await fetch(f"{idp.url}/.well-known/openid-configuration")
            assert reply.status == 200
            metadata = reply.json()
            assert metadata["issuer"] == idp.url
            assert metadata["authorization_endpoint"] == f"{idp.url}/authorize"
            assert metadata["token_endpoint"] == f"{idp.url}/token"
            assert metadata["jwks_uri"] == f"{idp.url}/jwks"
            assert metadata["userinfo_endpoint"] == f"{idp.url}/userinfo"
            assert metadata["id_token_signing_alg_values_supported"] == ["ES256"]
            jwk = await first_jwk(idp)
            assert jwk["alg"] == "ES256"
            assert jwk["use"] == "sig"
            assert "d" not in jwk

    async def test_ignores_a_forged_host_header_when_stamping_the_issuer(self) -> None:
        async with running_idp(
            config=config_with(hostname="0.0.0.0"),
            allow_remote_access=True,
        ) as idp:
            raw = await raw_exchange(
                "127.0.0.1",
                idp.port,
                "GET /.well-known/openid-configuration HTTP/1.1\r\n"
                "Host: evil.example\r\nConnection: close\r\n\r\n",
            )
            assert f'"issuer":"{idp.issuer}"' in raw
            assert "evil.example" not in raw

    async def test_refuses_a_host_that_is_not_this_server_while_bound_to_loopback(self) -> None:
        async with running_idp() as idp:
            for path in ("/", "/token", "/.well-known/openid-configuration"):
                raw = await raw_exchange(
                    idp.hostname,
                    idp.port,
                    f"GET {path} HTTP/1.1\r\nHost: evil.example:{idp.port}\r\n"
                    "Connection: close\r\n\r\n",
                )
                assert raw.split("\r\n")[0] == "HTTP/1.1 421 Misdirected Request"

    async def test_answers_its_loopback_names_and_its_issuer_as_host(self) -> None:
        async with running_idp(config=config_with(issuer="http://idp.test:9000")) as idp:
            for host in (
                f"127.0.0.1:{idp.port}",
                f"localhost:{idp.port}",
                f"LOCALHOST:{idp.port}",
                f"[::1]:{idp.port}",
                "idp.test:9000",
            ):
                raw = await raw_exchange(
                    idp.hostname,
                    idp.port,
                    f"GET /jwks HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
                )
                assert raw.split("\r\n")[0] == "HTTP/1.1 200 OK", host

    async def test_sends_the_page_security_headers_on_html_and_nosniff_on_everything(
        self,
    ) -> None:
        async with running_idp() as idp:
            page = await fetch(f"{idp.url}/")
            assert page.headers["content-security-policy"] == (
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
                "base-uri 'none'"
            )
            assert page.headers["x-frame-options"] == "DENY"
            assert page.headers["referrer-policy"] == "no-referrer"
            assert "form-action" not in page.headers["content-security-policy"]
            for path in ("/jwks", "/token", "/nowhere"):
                reply = await fetch(f"{idp.url}{path}")
                assert reply.headers["x-content-type-options"] == "nosniff", path

    async def test_pins_the_issuer_when_the_config_sets_one(self) -> None:
        async with running_idp(config=config_with(issuer="https://idp.test")) as idp:
            metadata = (await fetch(f"{idp.url}/.well-known/openid-configuration")).json()
            assert metadata["issuer"] == "https://idp.test"
            assert metadata["token_endpoint"] == "https://idp.test/token"

    async def test_keeps_the_published_jwks_stable_across_restarts_with_a_pinned_key(
        self,
    ) -> None:
        jwk = export_signing_key_jwk(generate_signing_key())
        async with running_idp(signing_keys=[import_signing_key_jwk(jwk)]) as idp:
            first = await first_jwk(idp)
            id_token = (await mint_tokens(idp, clientId="dev-client"))["id_token"]
        async with running_idp(signing_keys=[import_signing_key_jwk(jwk)]) as idp:
            second = await first_jwk(idp)
            assert (second["kid"], second["x"], second["y"]) == (
                first["kid"],
                first["x"],
                first["y"],
            )
            claims = verify_jwt(id_token, second)
            assert claims is not None
            assert claims["sub"] == "user-alice"


def _with_client_alg(**changes: object) -> tuple[DevIdpClientConfig, ...]:
    return tuple(
        dataclasses.replace(client, **changes) if client.id == "dev-client" else client  # type: ignore[arg-type]
        for client in default_dev_idp_config().clients
    )


class TestSigningAlgorithms:
    async def test_signs_an_rs256_clients_id_tokens_with_its_rs256_key(self) -> None:
        ec = generate_signing_key()
        rsa = generate_signing_key("RS256")
        config = config_with(clients=_with_client_alg(id_token_signed_response_alg="RS256"))
        async with running_idp(config=config, signing_keys=[ec, rsa]) as idp:
            rs_tokens = await mint_tokens(idp, clientId="dev-client")
            es_tokens = await mint_tokens(idp, clientId="dev-public-client")
            assert (verify_jwt(rs_tokens["id_token"], rsa.public_jwk) or {}).get("sub") == (
                "user-alice"
            )
            assert (verify_jwt(es_tokens["id_token"], ec.public_jwk) or {}).get("sub") == (
                "user-alice"
            )
            assert verify_jwt(rs_tokens["id_token"], ec.public_jwk) is None

    async def test_signs_a_jwt_clients_access_tokens_with_its_access_token_alg(self) -> None:
        ec = generate_signing_key()
        rsa = generate_signing_key("RS256")
        client = DevIdpClientConfig(
            id="rs256-api-client",
            secret="api-secret",
            redirect_uris=(),
            grants=("client_credentials",),
            access_token_format="jwt",
            audience="https://api.example.com",
            access_token_signed_response_alg="RS256",
        )
        config = config_with(clients=(*default_dev_idp_config().clients, client))
        async with running_idp(config=config, signing_keys=[ec, rsa]) as idp:
            reply = await post_form(
                f"{idp.url}/token",
                {
                    "grant_type": "client_credentials",
                    "client_id": "rs256-api-client",
                    "client_secret": "api-secret",
                },
            )
            claims = verify_jwt(reply.json()["access_token"], rsa.public_jwk)
            assert claims is not None
            assert claims["client_id"] == "rs256-api-client"

    async def test_refuses_to_start_when_a_client_has_no_key_for_its_access_token_alg(
        self,
    ) -> None:
        client = DevIdpClientConfig(
            id="rs256-api-client",
            redirect_uris=(),
            grants=("client_credentials",),
            access_token_format="jwt",
            audience="rs256-api-client",
            access_token_signed_response_alg="RS256",
        )
        with pytest.raises(
            ValueError,
            match=re.escape(
                "client rs256-api-client asks for RS256 access tokens, but the provider has "
                "no RS256 signing key"
            ),
        ):
            await start_dev_identity_provider(
                config=config_with(clients=(client,)), signing_keys=[generate_signing_key()]
            )

    async def test_starts_a_machine_only_client_on_an_ml_dsa_65_default_key(self) -> None:
        client = DevIdpClientConfig(
            id="machine",
            secret="machine-secret",
            redirect_uris=(),
            grants=("client_credentials",),
            access_token_format="jwt",
            audience="machine",
        )
        async with running_idp(
            config=config_with(clients=(client,)),
            signing_keys=[generate_signing_key("ML-DSA-65")],
        ):
            pass

    async def test_refuses_access_tokens_over_the_size_budget_ignoring_user_claims(
        self,
    ) -> None:
        def client(audience: str) -> DevIdpClientConfig:
            return DevIdpClientConfig(
                id="pq-api",
                secret="api-secret",
                redirect_uris=(),
                grants=("client_credentials",),
                access_token_format="jwt",
                access_token_signed_response_alg="ML-DSA-87",
                audience=audience,
            )

        users = (
            DevIdpUserConfig(
                id="user-alice",
                username=USERNAME,
                password=PASSWORD,
                claims={"profile": "x" * 1800},
            ),
        )
        async with running_idp(
            config=config_with(users=users, clients=(client("https://api.example.com"),)),
            signing_keys=[generate_signing_key(), generate_signing_key("ML-DSA-87")],
        ):
            pass
        with pytest.raises(
            ValueError,
            match=r"^the ML-DSA-87 access token for client pq-api would be about \d+ bytes, "
            r"over the 7900-byte max_access_token_bytes budget for user user-alice$",
        ):
            await start_dev_identity_provider(
                config=config_with(
                    users=users, clients=(client(f"https://api.example.com/{'a' * 1500}"),)
                ),
                signing_keys=[generate_signing_key(), generate_signing_key("ML-DSA-87")],
            )

    async def test_refuses_id_tokens_over_the_size_budget(self) -> None:
        with pytest.raises(
            ValueError,
            match=r"^the ML-DSA-65 ID token for client dev-client would be about \d+ bytes, "
            r"over the 3900-byte max_id_token_bytes budget for user user-alice$",
        ):
            await start_dev_identity_provider(
                config=config_with(
                    clients=(
                        dataclasses.replace(
                            default_dev_idp_config().clients[0],
                            id_token_signed_response_alg="ML-DSA-65",
                        ),
                    )
                ),
                signing_keys=[generate_signing_key(), generate_signing_key("ML-DSA-65")],
            )

    async def test_refuses_to_start_when_a_client_has_no_key_for_its_id_token_alg(self) -> None:
        with pytest.raises(
            ValueError,
            match=re.escape(
                "client dev-client asks for RS256 ID tokens, but the provider has no RS256 "
                "signing key"
            ),
        ):
            await start_dev_identity_provider(
                config=config_with(
                    clients=(
                        dataclasses.replace(
                            default_dev_idp_config().clients[0],
                            id_token_signed_response_alg="RS256",
                        ),
                    )
                ),
                signing_keys=[generate_signing_key()],
            )

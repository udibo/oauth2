"""The ``idp dev`` config: parsing, defaults, refusals, CORS origins and claims."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from udibo.oauth2.cli._idp._claims import claims_for_scope, claims_supported_by
from udibo.oauth2.cli._idp._config import (
    ConfigError,
    cors_origins_of,
    default_dev_idp_config,
    load_dev_idp_config,
    parse_dev_idp_config,
    post_logout_redirect_uris_of,
)
from udibo.oauth2.scope import Scope

SEEDED: dict[str, object] = {
    "preferred_username": "alice@example.com",
    "name": "Alice Example",
    "picture": "https://example.com/alice.png",
    "email": "alice@example.com",
    "email_verified": True,
    "address": {"country": "US"},
    "phone_number": "+1 555 0100",
    "phone_number_verified": False,
    "roles": ["admin"],
}


def refused(value: object, message: str) -> None:
    with pytest.raises(ConfigError) as caught:
        parse_dev_idp_config(value)
    assert message in str(caught.value)


class TestClaimsForScope:
    @pytest.mark.parametrize(
        ("scope", "expected"),
        [
            ("openid", ["roles"]),
            ("openid profile", ["name", "picture", "preferred_username", "roles"]),
            ("openid email", ["email", "email_verified", "roles"]),
            ("openid address", ["address", "roles"]),
            ("openid phone", ["phone_number", "phone_number_verified", "roles"]),
            ("openid profile email address phone", sorted(SEEDED)),
        ],
    )
    def test_releases_only_the_claims_its_scopes_map_to(
        self, scope: str, expected: list[str]
    ) -> None:
        assert sorted(claims_for_scope(SEEDED, Scope(scope))) == expected

    def test_releases_only_non_standard_claims_when_there_is_no_scope(self) -> None:
        assert claims_for_scope(SEEDED, None) == {"roles": ["admin"]}

    def test_keeps_each_released_claims_value(self) -> None:
        assert claims_for_scope(SEEDED, Scope("openid address")) == {
            "address": {"country": "US"},
            "roles": ["admin"],
        }

    def test_lists_sub_and_every_seeded_claim_once_sorted(self) -> None:
        assert claims_supported_by(
            [
                {"preferred_username": "a", "email": "a@example.com"},
                {"preferred_username": "b", "roles": []},
            ]
        ) == ["email", "preferred_username", "roles", "sub"]


class TestParseDevIdpConfig:
    def test_fills_every_default(self) -> None:
        config = parse_dev_idp_config({})
        assert config.port == 9000
        assert config.hostname == "127.0.0.1"
        assert config.consent == "auto"
        assert config.require_pkce is True
        assert config.grants.authorization_code is True
        assert config.grants.password is False
        assert config.users == default_dev_idp_config().users

    def test_defaults_a_users_id_to_its_username_and_its_claims_to_none(self) -> None:
        config = parse_dev_idp_config(
            {"users": [{"username": "dev@example.com", "password": "hunter2"}], "clients": []}
        )
        assert config.users[0].id == "dev@example.com"
        assert dict(config.users[0].claims) == {}

    def test_keeps_declared_users_clients_and_scopes(self) -> None:
        config = parse_dev_idp_config(
            {
                "issuer": "https://idp.test",
                "port": 4444,
                "consent": "prompt",
                "scopesSupported": ["openid", "orders:read"],
                "users": [
                    {"id": "u1", "username": "dev", "password": "pw", "claims": {"name": "Dev"}}
                ],
                "clients": [
                    {
                        "id": "web",
                        "secret": "s3cret",
                        "redirectUris": ["http://localhost:4000/cb"],
                        "grants": ["authorization_code"],
                    }
                ],
            }
        )
        assert config.issuer == "https://idp.test"
        assert config.port == 4444
        assert config.consent == "prompt"
        assert config.scopes_supported == ("openid", "orders:read")
        assert dict(config.users[0].claims) == {"name": "Dev"}
        assert config.clients[0].secret == "s3cret"

    def test_rejects_an_unknown_field(self) -> None:
        refused({"user": []}, "config.user is not a known option")

    @pytest.mark.parametrize(
        ("value", "message"),
        [
            (
                {"users": [{"username": "dev"}], "clients": []},
                "users[0].password must be a non-empty string",
            ),
            ({"port": "9000"}, "config.port must be an integer >= 0"),
            ({"port": 9000.5}, "config.port must be an integer >= 0"),
            ({"port": True}, "config.port must be an integer >= 0"),
            ({"consent": "maybe"}, 'config.consent must be "auto" or "prompt"'),
            ({"requirePKCE": "no"}, "config.requirePKCE must be true or false"),
            ({"requirePKCE": None}, "config.requirePKCE must be true or false"),
            ({"grants": {"password": "yes"}}, "config.grants.password must be true or false"),
            ({"grants": []}, "config.grants must be an object"),
            ({"users": {}}, "config.users must be an array"),
            ({"accessTokenLifetime": 0}, "config.accessTokenLifetime must be an integer >= 1"),
            (
                {"users": [], "clients": [{"id": "web", "grants": ["authorization_code"]}]},
                "clients[0].redirectUris must list at least one URI",
            ),
            (
                {
                    "users": [
                        {"username": "dev", "password": "pw"},
                        {"username": "dev", "password": "pw"},
                    ],
                    "clients": [],
                },
                'more than one user with id "dev"',
            ),
            (
                {
                    "users": [],
                    "clients": [
                        {"id": "web", "grants": ["client_credentials"]},
                        {"id": "web", "grants": ["client_credentials"]},
                    ],
                },
                'more than one client with id "web"',
            ),
        ],
    )
    def test_names_the_path_of_a_missing_or_mistyped_field(
        self, value: object, message: str
    ) -> None:
        refused(value, message)

    def test_keeps_require_pkce_false_when_the_config_sets_it(self) -> None:
        assert parse_dev_idp_config({"requirePKCE": False}).require_pkce is False

    def test_defaults_a_client_to_opaque_access_tokens_with_no_audience(self) -> None:
        config = parse_dev_idp_config(
            {"users": [], "clients": [{"id": "machine", "grants": ["client_credentials"]}]}
        )
        assert config.clients[0].access_token_format == "opaque"
        assert config.clients[0].audience is None
        assert all(c.access_token_format == "opaque" for c in default_dev_idp_config().clients)

    def test_defaults_a_jwt_clients_audience_to_its_client_id(self) -> None:
        config = parse_dev_idp_config(
            {
                "users": [],
                "clients": [
                    {"id": "machine", "grants": ["client_credentials"], "accessTokenFormat": "jwt"},
                    {
                        "id": "api-client",
                        "grants": ["client_credentials"],
                        "accessTokenFormat": "jwt",
                        "audience": "https://api.example.com",
                    },
                ],
            }
        )
        assert config.clients[0].access_token_format == "jwt"
        assert config.clients[0].audience == "machine"
        assert config.clients[1].audience == "https://api.example.com"

    @pytest.mark.parametrize("access_token_format", ["JWT", "at+jwt", "", True, 1, None])
    def test_refuses_an_access_token_format_other_than_opaque_or_jwt(
        self, access_token_format: object
    ) -> None:
        refused(
            {
                "users": [],
                "clients": [
                    {
                        "id": "machine",
                        "grants": ["client_credentials"],
                        "accessTokenFormat": access_token_format,
                    }
                ],
            },
            'clients[0].accessTokenFormat must be "opaque" or "jwt"',
        )

    @pytest.mark.parametrize("audience", ["", ["https://api.example.com"], 7])
    def test_refuses_an_audience_that_is_not_a_non_empty_string(self, audience: object) -> None:
        refused(
            {
                "users": [],
                "clients": [
                    {
                        "id": "machine",
                        "grants": ["client_credentials"],
                        "accessTokenFormat": "jwt",
                        "audience": audience,
                    }
                ],
            },
            "clients[0].audience must be a non-empty string",
        )

    @pytest.mark.parametrize("extra", [{}, {"accessTokenFormat": "opaque"}])
    def test_refuses_an_audience_on_an_opaque_client(self, extra: dict[str, Any]) -> None:
        refused(
            {
                "users": [],
                "clients": [
                    {
                        "id": "machine",
                        "grants": ["client_credentials"],
                        "audience": "https://api.example.com",
                        **extra,
                    }
                ],
            },
            'clients[0].audience only applies with "accessTokenFormat": "jwt"',
        )

    def test_keeps_the_signing_algorithms_a_pinned_key_list_and_an_id_token_alg(self) -> None:
        config = parse_dev_idp_config(
            {
                "signingAlgorithms": ["ES256", "RS256"],
                "clients": [
                    {
                        "id": "rp",
                        "redirectUris": ["https://rp.test/cb"],
                        "idTokenSignedResponseAlg": "RS256",
                    }
                ],
            }
        )
        pinned = parse_dev_idp_config(
            {"signingKey": [{"kty": "EC", "d": "a"}, {"kty": "RSA", "d": "b"}]}
        )
        assert config.signing_algorithms == ("ES256", "RS256")
        assert config.clients[0].id_token_signed_response_alg == "RS256"
        assert isinstance(pinned.signing_key, tuple)
        assert [dict(jwk) for jwk in pinned.signing_key] == [
            {"kty": "EC", "d": "a"},
            {"kty": "RSA", "d": "b"},
        ]

    @pytest.mark.parametrize(
        ("value", "message"),
        [
            (
                {"signingAlgorithms": ["ES256", "HS256"]},
                "config.signingAlgorithms[1] must be one of ES256, RS256",
            ),
            (
                {"signingAlgorithms": ["RS256", "RS256"]},
                "config.signingAlgorithms must not repeat an algorithm",
            ),
            ({"signingAlgorithms": []}, "config.signingAlgorithms must be a non-empty array"),
            ({"signingKey": []}, "config.signingKey must list at least one key"),
            (
                {"signingKey": {"kty": "EC", "d": "a"}, "signingAlgorithms": ["ES256"]},
                'config.signingAlgorithms cannot be combined with "signingKey"',
            ),
            ({"signingKey": {"kty": "EC"}}, "config.signingKey.d must be a non-empty string"),
            (
                {
                    "clients": [
                        {
                            "id": "rp",
                            "redirectUris": ["https://rp.test/cb"],
                            "idTokenSignedResponseAlg": "none",
                        }
                    ]
                },
                "clients[0].idTokenSignedResponseAlg must be one of ES256, RS256",
            ),
            (
                {
                    "clients": [
                        {
                            "id": "api",
                            "grants": ["client_credentials"],
                            "accessTokenSignedResponseAlg": "RS256",
                        }
                    ]
                },
                'clients[0].accessTokenSignedResponseAlg only applies with "accessTokenFormat": '
                '"jwt"',
            ),
        ],
    )
    def test_refuses_bad_signing_settings(self, value: object, message: str) -> None:
        refused(value, message)

    def test_keeps_a_jwt_clients_access_token_algorithm(self) -> None:
        config = parse_dev_idp_config(
            {
                "clients": [
                    {
                        "id": "api",
                        "grants": ["client_credentials"],
                        "accessTokenFormat": "jwt",
                        "accessTokenSignedResponseAlg": "RS256",
                    }
                ]
            }
        )
        assert config.clients[0].access_token_signed_response_alg == "RS256"

    def test_refuses_a_config_that_is_not_an_object(self) -> None:
        values: tuple[object, ...] = ([], "x", None, 1)
        for value in values:
            with pytest.raises(ConfigError):
                parse_dev_idp_config(value)


class TestLoadDevIdpConfig:
    def test_reads_and_validates_a_config_file(self, tmp_path: Path) -> None:
        path = tmp_path / "idp.json"
        path.write_text(
            json.dumps(
                {
                    "port": 4100,
                    "users": [{"username": "dev", "password": "pw"}],
                    "clients": [{"id": "web", "redirectUris": ["http://localhost:4000/cb"]}],
                }
            )
        )
        config = load_dev_idp_config(str(path))
        assert config.port == 4100
        assert config.users[0].username == "dev"
        assert config.clients[0].grants == ("authorization_code", "refresh_token")

    def test_names_the_file_when_the_json_is_malformed(self, tmp_path: Path) -> None:
        path = tmp_path / "idp.json"
        path.write_text("{ not json")
        with pytest.raises(ValueError, match="is not valid JSON") as caught:
            load_dev_idp_config(str(path))
        assert str(path) in str(caught.value)

    def test_names_the_file_when_a_field_is_invalid(self, tmp_path: Path) -> None:
        path = tmp_path / "idp.json"
        path.write_text(json.dumps({"port": -1}))
        with pytest.raises(ValueError, match=r"config\.port must be an integer") as caught:
            load_dev_idp_config(str(path))
        assert str(path) in str(caught.value)

    def test_reports_a_missing_file_by_name(self) -> None:
        with pytest.raises(ValueError, match=r"cannot read config /nonexistent/idp\.json"):
            load_dev_idp_config("/nonexistent/idp.json")


class TestCorsOrigins:
    def test_defaults_cors_origins_to_none_and_keeps_the_listed_ones(self) -> None:
        assert parse_dev_idp_config({}).cors_origins == ()
        assert parse_dev_idp_config(
            {"corsOrigins": ["http://localhost:4200", "https://app.test"]}
        ).cors_origins == ("http://localhost:4200", "https://app.test")

    @pytest.mark.parametrize(
        "entry",
        [
            "*",
            "null",
            "localhost:3000",
            "http://localhost:3000/",
            "http://localhost:3000/app",
            "http://*.example.com",
            "http://LOCALHOST:3000",
            "http://localhost:80",
            "com.example.app://callback",
            "file:///tmp/app.html",
        ],
    )
    def test_refuses_a_cors_origins_entry_that_is_not_a_bare_origin(self, entry: str) -> None:
        refused(
            {"corsOrigins": ["http://ok.test", entry]},
            "config.corsOrigins[1] must be an http(s) origin with no path",
        )

    def test_refuses_cors_origins_that_is_not_an_array(self) -> None:
        refused(
            {"corsOrigins": "http://localhost:3000"},
            "config.corsOrigins must be an array of strings",
        )

    def test_derives_the_allowed_origins(self) -> None:
        config = parse_dev_idp_config(
            {
                "clients": [
                    {
                        "id": "spa",
                        "redirectUris": [
                            "http://localhost:3000/callback",
                            "http://localhost:3000/silent",
                            "https://app.test/cb?x=1",
                        ],
                        "postLogoutRedirectUris": ["http://localhost:3001/signed-out"],
                    },
                    {"id": "native", "redirectUris": ["com.example.app:/callback"]},
                ],
                "corsOrigins": ["http://localhost:4200"],
            }
        )
        assert sorted(cors_origins_of(config)) == [
            "http://localhost:3000",
            "http://localhost:3001",
            "http://localhost:4200",
            "https://app.test",
        ]

    def test_ignores_a_cors_origins_entry_that_is_not_an_origin_without_the_parser(
        self,
    ) -> None:

        config = dataclasses.replace(
            default_dev_idp_config(),
            clients=(),
            cors_origins=(
                "*",
                "null",
                "http://localhost:3000/app",
                "http://*.a.test",
                "http://a.test",
            ),
        )
        assert list(cors_origins_of(config)) == ["http://a.test"]


class TestPostLogoutRedirectUris:
    def test_accepts_post_logout_redirect_uris_alongside_redirect_uris(self) -> None:
        (client,) = parse_dev_idp_config(
            {
                "clients": [
                    {
                        "id": "spa",
                        "redirectUris": ["http://localhost:3000/callback"],
                        "postLogoutRedirectUris": ["http://localhost:3000/signed-out"],
                    }
                ]
            }
        ).clients
        assert client.post_logout_redirect_uris == ("http://localhost:3000/signed-out",)
        assert post_logout_redirect_uris_of(client) == (
            "http://localhost:3000/signed-out",
            "http://localhost:3000/callback",
        )

    def test_names_the_path_of_a_mistyped_post_logout_redirect_uris(self) -> None:
        refused(
            {
                "clients": [
                    {
                        "id": "spa",
                        "redirectUris": ["http://localhost:3000/callback"],
                        "postLogoutRedirectUris": "http://localhost:3000/",
                    }
                ]
            },
            "clients[0].postLogoutRedirectUris must be an array of strings",
        )

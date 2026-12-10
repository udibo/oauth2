"""Replays ``spec/metadata.yaml``, ``spec/identity.yaml`` and ``spec/presence.yaml``.

The first two as ``typescript/src/spec.test.ts`` does; the presence cases as
Go's ``text_spec_internal_test.go`` and ``presence_spec_test.go`` do.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import pytest

from udibo.oauth2 import ABSENT, BUILT_IN_GRANT_TYPES, Client, User
from udibo.oauth2.client import restore_auth_request_record, stored_auth_request_record
from udibo.oauth2.http import Request
from udibo.oauth2.identity import IdentityErrorCode, identity_error_status
from udibo.oauth2.identity.passkeys.service import _user_handle_matches  # pyright: ignore[reportPrivateUsage]
from udibo.oauth2.server import (
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    ClientCredentialsGrant,
    DeviceAuthorizationGrant,
    DpopOptions,
    MemoryDpopReplayStore,
    StaticSigningKeyProvider,
    generate_signing_key,
)
from udibo.oauth2.testing import MemoryDeviceAuthorizationService

from ._server_fixtures import ISSUER, create_test_services, get_request
from ._shared import spec

METADATA = spec("metadata.yaml")
IDENTITY = spec("identity.yaml")
DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
SIGNING_KEY = generate_signing_key()


@dataclass(frozen=True)
class Configuration:
    authorization_code_grant: bool = False
    challenge_methods: bool = True
    device_grant: bool = False
    scopes_supported: bool = False
    claims_supported: bool = False
    dpop: bool = False
    signing_keys: bool = False
    end_session: bool = False
    acr_values: bool = False

    def conditions(self) -> set[str]:
        holding: set[str] = set()
        if self.authorization_code_grant:
            holding.add("authorization_code_grant")
            if self.challenge_methods:
                holding.add("challenge_methods")
        for flag, condition in (
            (self.device_grant, "device_authorization"),
            (self.scopes_supported, "scopes_supported"),
            (self.claims_supported, "claims_supported"),
            (self.dpop, "dpop"),
            (self.signing_keys, "signing_keys"),
            (self.end_session, "end_session"),
            (self.acr_values, "acr_values"),
        ):
            if flag:
                holding.add(condition)
        return holding


CONFIGURATIONS = (
    Configuration(),
    Configuration(authorization_code_grant=True),
    Configuration(authorization_code_grant=True, challenge_methods=False),
    Configuration(device_grant=True, scopes_supported=True, claims_supported=True),
    Configuration(dpop=True),
    Configuration(signing_keys=True),
    Configuration(signing_keys=True, end_session=True, acr_values=True),
    Configuration(
        authorization_code_grant=True,
        signing_keys=True,
        end_session=True,
        acr_values=True,
        dpop=True,
        device_grant=True,
        scopes_supported=True,
        claims_supported=True,
    ),
)


async def _end_session(*_args: object) -> None:
    return None


def create_server(
    configuration: Configuration,
) -> tuple[AuthorizationServer[Client, User], AuthorizationServerContext[Client, User]]:
    services = create_test_services()
    devices: MemoryDeviceAuthorizationService[Client, User] = MemoryDeviceAuthorizationService(
        client_service=services.client_service,
        user_service=services.user_service,
        clock=services.clock,
    )
    context: AuthorizationServerContext[Client, User] = AuthorizationServerContext(
        services=services.services(device_authorization_service=devices),
        issuer=ISSUER,
        verification_uri=f"{ISSUER}/device",
    )
    code_grant: AuthorizationCodeGrant[Client, User] | None = None
    if configuration.authorization_code_grant:
        code_grant = (
            AuthorizationCodeGrant(clock=services.clock)
            if configuration.challenge_methods
            else AuthorizationCodeGrant(
                challenge_methods={}, require_pkce=False, clock=services.clock
            )
        )
    options: dict[str, Any] = {}
    if configuration.scopes_supported:
        options["scopes_supported"] = ("read", "write")
    if configuration.claims_supported:
        options["claims_supported"] = ("sub",)
    if configuration.dpop:
        options["dpop"] = DpopOptions(replay_store=MemoryDpopReplayStore(clock=services.clock))
    if configuration.signing_keys:
        options["signing_keys"] = StaticSigningKeyProvider([SIGNING_KEY])
    if configuration.end_session:
        options["end_session"] = _end_session
    if configuration.acr_values:
        options["acr_values_supported"] = ("urn:mace",)
    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=lambda _request: context,
        grants=AuthorizationServerGrants(
            client_credentials=ClientCredentialsGrant(clock=services.clock),
            authorization_code=code_grant,
            device_code=(
                DeviceAuthorizationGrant(clock=services.clock)
                if configuration.device_grant
                else None
            ),
        ),
        clock=services.clock,
        **options,
    )
    return server, context


@pytest.mark.parametrize(
    "configuration",
    [pytest.param(c, id=",".join(sorted(c.conditions())) or "none") for c in CONFIGURATIONS],
)
def test_advertises_the_fields_whose_conditions_hold(configuration: Configuration) -> None:
    holding = configuration.conditions()
    server, context = create_server(configuration)
    metadata: dict[str, object] = dict(server.get_metadata(context))
    expected = [field for field in METADATA["fields"] if all(c in holding for c in field["when"])]
    assert sorted(metadata) == sorted(field["name"] for field in expected)
    for field in expected:
        if "value" in field:
            assert metadata[field["name"]] == field["value"], field["name"]


def test_orders_the_built_in_grant_types_as_grant_type_order_lists_them() -> None:
    assert [str(grant_type) for grant_type in BUILT_IN_GRANT_TYPES] == METADATA["grant_type_order"]
    server, context = create_server(Configuration(authorization_code_grant=True, device_grant=True))
    served = {"authorization_code", "client_credentials", DEVICE_GRANT_TYPE}
    assert server.get_metadata(context).get("grant_types_supported") == [
        grant_type for grant_type in METADATA["grant_type_order"] if grant_type in served
    ]


def test_covers_every_declared_condition() -> None:
    covered = {condition for c in CONFIGURATIONS for condition in c.conditions()}
    assert sorted(covered) == sorted(c["name"] for c in METADATA["conditions"])


async def test_answers_404_for_the_openid_configuration_without_signing_keys() -> None:
    server, _ = create_server(Configuration())
    request: Request = get_request(f"{ISSUER}/.well-known/openid-configuration")
    response = await server.handle_oidc_metadata_request(request)
    assert response.status == 404
    assert json.loads(response.body)["error"] == "not_found"


def test_has_exactly_the_identity_error_codes() -> None:
    assert sorted(str(code) for code in IdentityErrorCode) == sorted(
        entry["code"] for entry in IDENTITY["errors"]
    )


@pytest.mark.parametrize("entry", IDENTITY["errors"], ids=lambda entry: entry["code"])
def test_identity_error_answers_its_status(entry: dict[str, Any]) -> None:
    assert identity_error_status(IdentityErrorCode(entry["code"])) == entry["status"]


PRESENCE = spec("presence.yaml")


def test_presence_names_the_two_three_state_fields() -> None:
    assert sorted(field["name"] for field in PRESENCE["fields"]) == [
        "auth-request-max-age",
        "passkey-assertion-user-handle",
    ]


def test_presence_names_the_python_forms() -> None:
    forms = {field["name"]: field["forms"].get("python", "") for field in PRESENCE["fields"]}
    assert forms["auth-request-max-age"].startswith("RecordedMaxAge")
    assert "userHandle" in forms["passkey-assertion-user-handle"]


@pytest.mark.parametrize(
    ("stored", "state"),
    [
        ({}, "absent"),
        ({"max_age": None}, "null"),
        ({"max_age": 0}, "value"),
        ({"max_age": 300}, "value"),
    ],
)
def test_auth_request_max_age_keeps_absent_and_null_apart(
    stored: dict[str, object], state: str
) -> None:
    raw: dict[str, object] = {
        "code_verifier": "v",
        "created_at": "2026-01-01T00:00:00+00:00",
        "scope_forwarded": True,
        **stored,
    }
    record = restore_auth_request_record(raw)  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    read = "absent" if record.max_age is ABSENT else "null" if record.max_age is None else "value"
    assert read == state
    back = stored_auth_request_record(record)
    assert {k: v for k, v in back.items() if k == "max_age"} == stored


@pytest.mark.parametrize(
    ("response", "verifies"),
    [
        ({}, True),
        ({"userHandle": ""}, True),
        ({"userHandle": None}, False),
        ({"userHandle": "dXNlci0x"}, True),
        ({"userHandle": "dXNlci0y"}, False),
    ],
)
def test_passkey_user_handle_keeps_absent_and_null_apart(
    response: dict[str, object], verifies: bool
) -> None:
    assert _user_handle_matches(response, "user-1") is verifies

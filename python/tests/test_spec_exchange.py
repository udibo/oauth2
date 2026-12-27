"""Replays ``spec/exchange.yaml`` through both grants, as ``typescript/src/spec.test.ts`` does."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import pytest

from udibo.oauth2 import (
    Client,
    InvalidTargetError,
    OAuth2Error,
    Secret,
    ServerError,
    TemporarilyUnavailableError,
    User,
)
from udibo.oauth2.http import Response
from udibo.oauth2.models import AuthorizationCode, DeviceAuthorization
from udibo.oauth2.server import (
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    DeviceAuthorizationGrant,
)
from udibo.oauth2.server.services import CodeClaimed, CodeRefused
from udibo.oauth2.testing import (
    MemoryAuthorizationCodeService,
    MemoryDeviceAuthorizationService,
    MemoryTokenStore,
)

from ._server_fixtures import (
    CHALLENGE,
    ISSUER,
    VERIFIER,
    basic_auth_header,
    create_test_services,
    token_request,
)
from ._shared import spec

EXCHANGE = spec("exchange.yaml")
DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
SENTINEL = "operational-error-sentinel: store connection lost"
USER = User(id="user-1", username="user")
CLIENT = Client(id="client-1", grants=("authorization_code", DEVICE_GRANT_TYPE))


def store_error(outcome: str) -> BaseException | None:
    return {
        "refused": InvalidTargetError("refused by the store"),
        "refused_server_error": ServerError("store failed"),
        "failed_client_error": InvalidTargetError("refused by the store"),
        "failed_server_error": TemporarilyUnavailableError("store unavailable"),
        "failed_other": RuntimeError(SENTINEL),
    }.get(outcome)


def stub(outcome: str, real: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
    async def exchange(self: object, *args: object) -> Any:
        if outcome == "exchanged":
            return await real(self, *args)
        if outcome == "claimed":
            return CodeClaimed()
        error = store_error(outcome)
        assert error is not None
        if outcome.startswith("refused"):
            assert isinstance(error, OAuth2Error)
            return CodeRefused(error=error)
        raise error

    return exchange


@dataclass
class Fixture:
    server: AuthorizationServer[Client, User]
    consumed: list[object]
    replay_checks: list[object]


async def exchange_fixture(
    monkeypatch: pytest.MonkeyPatch, outcome: str, *, device: bool, lost_consume: bool = False
) -> Fixture:
    services = create_test_services()
    clock = services.clock
    codes: MemoryAuthorizationCodeService[Client, User] = MemoryAuthorizationCodeService(
        client_service=services.client_service, user_service=services.user_service, clock=clock
    )
    devices: MemoryDeviceAuthorizationService[Client, User] = MemoryDeviceAuthorizationService(
        client_service=services.client_service, user_service=services.user_service, clock=clock
    )
    tokens: MemoryTokenStore[Client, User] = MemoryTokenStore(
        client_service=services.client_service,
        user_service=services.user_service,
        authorization_code_service=codes,
        device_authorization_service=devices,
        clock=clock,
    )
    await services.user_service.add(USER, "pw")
    await services.client_service.add(CLIENT, "secret", USER.id)
    expires_at = clock.now() + timedelta(minutes=1)
    await codes.save(
        AuthorizationCode(
            code=Secret("spec-code"),
            challenge=CHALLENGE,
            expires_at=expires_at,
            client=CLIENT,
            user=USER,
        )
    )
    await devices.save(
        DeviceAuthorization(
            device_code=Secret("spec-device-code"),
            user_code=Secret("SPEC-CODE"),
            expires_at=expires_at,
            interval=timedelta(seconds=0),
            client=CLIENT,
            user=USER,
            authorized=True,
        )
    )
    context: AuthorizationServerContext[Client, User] = AuthorizationServerContext(
        services=services.services(
            token_service=tokens,
            authorization_code_service=codes,
            device_authorization_service=devices,
        ),
        issuer=ISSUER,
    )
    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=lambda _request: context,
        grants=AuthorizationServerGrants(
            authorization_code=AuthorizationCodeGrant(clock=clock),
            device_code=DeviceAuthorizationGrant(clock=clock),
        ),
        clock=clock,
    )
    consumed: list[object] = []
    replay_checks: list[object] = []
    method = "exchange_device_code" if device else "exchange_code"
    monkeypatch.setattr(MemoryTokenStore, method, stub(outcome, getattr(MemoryTokenStore, method)))
    service_class = MemoryDeviceAuthorizationService if device else MemoryAuthorizationCodeService
    real_revoke = service_class.revoke

    async def revoke(self: object, key: object, /) -> bool:
        consumed.append(key)
        if lost_consume:
            return False
        return await real_revoke(self, key)  # type: ignore[arg-type]

    monkeypatch.setattr(service_class, "revoke", revoke)
    real_revoke_code = MemoryTokenStore.revoke_code

    async def revoke_code(self: Any, *args: Any) -> Any:
        replay_checks.append(args)
        return await real_revoke_code(self, *args)

    monkeypatch.setattr(MemoryTokenStore, "revoke_code", revoke_code)
    return Fixture(server=server, consumed=consumed, replay_checks=replay_checks)


async def request(fixture: Fixture, *, device: bool) -> Response:
    form = (
        {"grant_type": DEVICE_GRANT_TYPE, "device_code": "spec-device-code"}
        if device
        else {"grant_type": "authorization_code", "code": "spec-code", "code_verifier": VERIFIER}
    )
    return await fixture.server.handle_token_request(
        token_request(form, basic_auth_header("client-1", "secret"))
    )


def expect_action(
    response: Response, outcome: str, action: dict[str, Any], fixture: Fixture, lost_consume: bool
) -> None:
    body = json.loads(response.body)
    if action["error"] is None:
        assert response.status == 200, body
    else:
        error = store_error(outcome)
        expected = (
            str(error.code)
            if action["error"] == "store" and isinstance(error, OAuth2Error)
            else action["error"]
        )
        assert body["error"] == expected
        if "description" in action:
            assert body["error_description"] == action["description"]
    assert bool(fixture.consumed) is action["consume"], "consume"
    replay = action["replay_check"]
    assert bool(fixture.replay_checks) is (lost_consume if replay == "lost_consume" else replay)


def expect_redacted(response: Response, outcome: str) -> None:
    error = store_error(outcome)
    if error is None or isinstance(error, OAuth2Error):
        return
    body = json.loads(response.body)
    assert sorted(body) == ["error", "error_description"]
    assert body["error"] == "server_error"
    assert SENTINEL not in response.body.decode()


def leaves_code_claimable(action: dict[str, Any]) -> bool:
    return not action["consume"] and action["error"] in ("store", "server_error")


def test_limits_no_row_to_a_language() -> None:
    for row in EXCHANGE["outcomes"]:
        assert sorted(row) == ["description", "grants", "outcome"]


ROWS = [pytest.param(row, id=row["outcome"]) for row in EXCHANGE["outcomes"]]


@pytest.mark.parametrize("lost_consume", [False, True])
@pytest.mark.parametrize("row", ROWS)
async def test_authorization_code_grant_answers_each_outcome(
    monkeypatch: pytest.MonkeyPatch, row: dict[str, Any], lost_consume: bool
) -> None:
    outcome = row["outcome"]
    action = row["grants"]["authorization_code"]
    fixture = await exchange_fixture(monkeypatch, outcome, device=False, lost_consume=lost_consume)
    response = await request(fixture, device=False)
    expect_redacted(response, outcome)
    expect_action(response, outcome, action, fixture, lost_consume)
    if leaves_code_claimable(action):
        monkeypatch.undo()
        retry = await request(fixture, device=False)
        assert retry.status == 200, "a retry after the store recovers redeems the same code"


@pytest.mark.parametrize("row", ROWS)
async def test_device_code_grant_answers_each_outcome(
    monkeypatch: pytest.MonkeyPatch, row: dict[str, Any]
) -> None:
    outcome = row["outcome"]
    action = row["grants"]["device_code"]
    fixture = await exchange_fixture(monkeypatch, outcome, device=True)
    response = await request(fixture, device=True)
    expect_redacted(response, outcome)
    expect_action(response, outcome, action, fixture, False)
    if leaves_code_claimable(action):
        monkeypatch.undo()
        retry = await request(fixture, device=True)
        assert retry.status == 200, "a retry after the store recovers redeems the same device code"

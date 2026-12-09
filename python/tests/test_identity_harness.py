"""The conformance identity harness: its user store passes the shared contract, and its control API answers."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

from aiohttp.test_utils import TestClient, TestServer

from udibo.oauth2.testing.contract import (
    IdentityResetStep,
    IdentityUserContractProfile,
    IdentityUserStoreContract,
)

PATH = Path(__file__).parent.parent / "conformance" / "identity_harness.py"


def load_harness() -> ModuleType:
    spec = importlib.util.spec_from_file_location("identity_harness", PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["identity_harness"] = module
    spec.loader.exec_module(module)
    return module


HARNESS = load_harness()


def _record(store: Any, user_id: str) -> Any:
    record = store.records.get(user_id)
    assert record is not None, f"no user {user_id}"
    return record


class TestHarnessUserStore(IdentityUserStoreContract[Any]):
    """HARNESS.md: the harness's user store must pass the identity-user-store contract."""

    legacy_credentials = True
    unknown_user_id = "user-999"

    async def make_store(self) -> Any:
        return HARNESS.HarnessUsers()

    def make_profile(self, sequence: int) -> IdentityUserContractProfile:
        email = f"user{sequence}@example.invalid"
        return IdentityUserContractProfile(
            profile={"login": f"user{sequence}", "email": email},
            identifier=f"user{sequence}",
            email=email,
        )

    async def remove_credential(self, store: Any, user_id: str) -> None:
        _record(store, user_id).credential = None

    async def set_email(self, store: Any, user_id: str, email: str) -> None:
        record = _record(store, user_id)
        record.user.email = email
        record.verified = False

    async def is_email_verified(self, store: Any, user_id: str) -> bool:
        return bool(_record(store, user_id).verified)

    async def set_legacy_credential(self, store: Any, user_id: str, phc: str) -> None:
        _record(store, user_id).legacy = phc

    async def start_session(self, store: Any, user_id: str) -> str:
        return str(store.start_session(user_id))

    async def is_session_live(self, store: Any, session_id: str) -> bool:
        return session_id in store.sessions

    async def fail_next_reset(self, store: Any, step: IdentityResetStep) -> None:
        store.fail_reset = str(step)


async def _post(client: TestClient[Any, Any], path: str, body: object) -> tuple[int, Any]:
    response = await client.post(path, json=body)
    text = await response.text()
    return response.status, (await response.json()) if text else None


async def test_control_api() -> None:
    async with TestClient(TestServer(HARNESS.make_app(HARNESS.Harness()))) as client:
        info = await (await client.get("/__conformance/info")).json()
        assert info["language"] == "python"
        assert info["role"] == "identity"
        call = "/__conformance/identity/call"
        assert await _post(client, call, {"op": "sign_in", "args": {}}) == (
            503,
            {"error": "not_seeded"},
        )
        configure = "/__conformance/identity/configure"
        status, body = await _post(client, configure, {"lockout": {"nope": 1}})
        assert (status, body["error_description"]) == (400, "unknown field lockout.nope")
        status, _ = await _post(client, configure, {"faults": {"nowhere": {}}})
        assert status == 400
        status, _ = await _post(client, configure, {"resolver": {"returns": "create"}})
        assert status == 400
        assert (await _post(client, configure, {"password": {"iterations": 10}}))[0] == 204

        status, answer = await _post(
            client,
            call,
            {
                "op": "sign_up",
                "args": {
                    "login": "ada",
                    "email": "ada@example.com",
                    "password": "correct horse battery",
                },
            },
        )
        assert status == 200
        assert answer["ok"] == {"user_id": "user-1"}
        assert answer["events"] == [{"user_id": "user-1", "type": "sign_up"}]
        status, answer = await _post(
            client, call, {"op": "sign_in", "args": {"identifier": "ada", "password": "wrong"}}
        )
        assert answer["ok"] == {"user_id": None}
        assert 0 < answer["waited_ms"] <= 250  # the floor less the time the check took
        assert answer["events"][0]["type"] == "sign_in.failed"
        assert (await _post(client, call, {"op": "nope", "args": {}}))[0] == 404
        assert (await _post(client, call, {"op": "sign_in", "args": {"identifier": "ada"}}))[
            0
        ] == 400
        status, _ = await _post(
            client, call, {"op": "sign_in", "args": {"identifier": 1, "password": "x"}}
        )
        assert status == 400

        faults = "/__conformance/identity/faults"
        status, _ = await _post(
            client,
            faults,
            {
                "users.find_by_identifier": {
                    "error": "rate_limited",
                    "before": [
                        {"clock": {"advance_ms": 5}},
                        {"call": "users.get", "args": {"id": "user-1"}},
                    ],
                },
            },
        )
        assert status == 204
        status, answer = await _post(
            client, call, {"op": "sign_in", "args": {"identifier": "ada", "password": "x"}}
        )
        assert answer["error"] == {"code": "rate_limited", "status": 429}
        assert answer["before_answers"][0]["op"] == "users.get"
        assert answer["now_ms"] == HARNESS.START_MS + 5
        fired = await (await client.get(faults)).json()
        assert fired == {"fired": {"users.find_by_identifier": 1}}
        assert (await _post(client, faults, {"users.get_credential": {"plain": True}}))[0] == 204
        status, answer = await _post(
            client, call, {"op": "sign_in", "args": {"identifier": "ada", "password": "x"}}
        )
        assert answer["error"] == {"code": "unexpected"}
        assert (await _post(client, faults, {"users.create": {"error": "nope"}}))[0] == 400
        assert (await _post(client, faults, {}))[0] == 204

        status, body = await _post(
            client,
            "/__conformance/identity/batch",
            {"calls": [{"op": "rate.check", "args": {"key": "k"}}] * 2},
        )
        assert [a["ok"]["remaining"] for a in body["answers"]] == [9, 8]
        status, body = await _post(
            client,
            "/__conformance/identity/parallel",
            {"calls": [{"op": "lockout.reserve", "args": {"user": "u"}}] * 3},
        )
        assert sorted(a["ok"]["failures"] for a in body["answers"]) == [1, 2, 3]
        assert "events" not in body["answers"][0]

        clock = "/__conformance/clock"
        assert (await _post(client, clock, {"advance": 1}))[0] == 400
        assert await _post(client, clock, {"set_ms": 5}) == (200, {"now_ms": 5})
        assert (await _post(client, "/__conformance/identity/reset", None))[0] == 204
        assert (await _post(client, call, {"op": "sign_in", "args": {}}))[0] == 503
        assert (await client.get("/elsewhere")).status == 404

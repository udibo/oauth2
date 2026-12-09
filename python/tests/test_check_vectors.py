"""``conformance/vectors/check-answer.json`` through ``check_permissions``, per ``spec/check.yaml``."""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests._shared import spec, vector
from udibo.oauth2 import ServerError
from udibo.oauth2.client import CheckResource, check_permissions
from udibo.oauth2.http import Request, Response
from udibo.oauth2.transport import HttpLimits

CASES: list[dict[str, Any]] = vector("check-answer.json")["cases"]
RULES: list[str] = [rule["id"] for rule in spec("check.yaml")["rules"]]


class Answering:
    def __init__(self, answer: object) -> None:
        self.answer = answer

    async def send(self, _request: Request, _limits: HttpLimits, /) -> Response:
        return Response(
            status=200,
            headers=(("content-type", "application/json"),),
            body=json.dumps(self.answer).encode(),
        )


def _resource(value: dict[str, str] | None) -> CheckResource | None:
    return None if value is None else CheckResource(type=value["type"], id=value["id"])


def test_every_case_names_a_rule_and_every_rule_is_exercised() -> None:
    named = {case["rule"] for case in CASES}
    assert named <= set(RULES), f"cases name unknown rules: {sorted(named - set(RULES))}"
    assert set(RULES) <= named, f"rules no case exercises: {sorted(set(RULES) - named)}"


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
async def test_check_answer(case: dict[str, Any]) -> None:
    check = check_permissions(
        "https://tenant.example.com/api/check",
        "token-1",
        case["permissions"],
        resource=_resource(case["resource"]),
        transport=Answering(case["answer"]),
    )
    if case["accepted"]:
        result = await check
        expected = case["result"]
        assert result.subject == expected["subject"]
        assert result.resource == _resource(expected["resource"])
        assert dict(result.results) == expected["results"]
    else:
        with pytest.raises(ServerError) as raised:
            await check
        assert raised.value.is_upstream, f"{case['name']} is not marked upstream"

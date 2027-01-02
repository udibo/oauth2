"""Check the permissions on a post's organization using a local HTTP fixture."""

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import udibo.oauth2.http as oauth_http

# region check-permissions
from udibo.oauth2 import TemporarilyUnavailableError, transport
from udibo.oauth2.client import CheckResource, check_permissions


async def check_post(
    endpoint: str, access_token: str, post: dict[str, str], client: transport.HttpTransport
) -> list[str]:
    """Report access to a post in its owning organization."""
    post_id = post["id"]
    permissions = ["posts:write", "posts:delete"]
    try:
        answer = await check_permissions(
            endpoint,
            access_token,
            permissions,
            resource=CheckResource(type="organization", id=post["organizationId"]),
            transport=client,
        )
    except TemporarilyUnavailableError:
        return [f"{post_id} check: temporarily unavailable"]

    lines: list[str] = []
    for permission in permissions:
        action = permission.removeprefix("posts:")
        decision = "allowed" if answer.results[permission] else "denied"
        lines.append(f"{post_id} {action}: {decision}")
    return lines


# endregion


@dataclass
class FixtureTransport:
    """A single in-process exchange with the fictional tenant."""

    fixture: dict[str, Any]
    case: dict[str, Any]
    called: bool = False

    async def send(
        self, request: oauth_http.Request, limits: transport.HttpLimits, /
    ) -> oauth_http.Response:
        """Verify the client's request before returning this case's response."""
        resource = {"type": "organization", "id": self.fixture["organization"]["id"]}
        expected_body = {"permissions": self.fixture["permissions"], "resource": resource}
        if (
            self.called
            or request.method != "POST"
            or request.url != self.fixture["endpoint"]
            or request.header("authorization") != f"Bearer {self.fixture['accessToken']}"
            or request.header("content-type") != "application/json"
            or json.loads(request.body) != expected_body
        ):
            raise transport.RequestRefusedError("Unexpected permission check request")
        self.called = True
        if self.case["status"] != 200:
            return oauth_http.Response(status=self.case["status"])
        body = {
            "subject": self.fixture["subject"],
            "resource": resource,
            "results": self.case["results"],
        }
        return oauth_http.Response(
            status=200,
            headers=(("content-type", "application/json"),),
            body=json.dumps(body).encode(),
        )


async def run(fixture: dict[str, Any]) -> None:
    """Fail if a request or an outcome differs from the shared cases."""
    for case in fixture["cases"]:
        client = FixtureTransport(fixture, case)
        lines = await check_post(
            fixture["endpoint"], fixture["accessToken"], fixture["post"], client
        )
        if not client.called or lines != case["expected"]:
            raise AssertionError(f"Unexpected outcome for HTTP {case['status']}: {lines}")
        print(*lines, sep="\n")


if __name__ == "__main__":
    path = Path(__file__).with_name("cases.json")
    if not path.exists():
        path = path.parent.parent / "cases.json"
    asyncio.run(run(json.loads(path.read_text(encoding="utf-8"))))

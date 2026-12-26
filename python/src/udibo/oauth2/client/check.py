"""Ask an application's check endpoint which permissions a caller holds.

Ported from ``typescript/src/client/check.ts``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import cast

from udibo.oauth2 import _json
from udibo.oauth2.client import _http
from udibo.oauth2.client._http import upstream
from udibo.oauth2.errors import OAuth2Error, ServerError, TemporarilyUnavailableError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.secret import Secret
from udibo.oauth2.transport import AiohttpTransport, HttpTransport

__all__ = ["CheckPermissionsResult", "CheckResource", "check_permissions"]

_WHAT = "check endpoint"


@dataclass(frozen=True, slots=True)
class CheckResource:
    """The resource a permission check is about, such as an organization."""

    type: str
    """The resource kind — ``organization``, or any application-defined type the endpoint's
    authorization model recognizes. An unrecognized type is a 400 from the endpoint, never a
    guess.
    """
    id: str
    """The resource's id, in the application's own identifier scheme."""


@dataclass(frozen=True, slots=True)
class CheckPermissionsResult:
    """The check endpoint's answer.

    Attributes:
        subject: Whose permissions were checked.
        resource: The resource they were checked on, or ``None`` for the
            credential's own scope.
        results: Each asked permission and whether the subject holds it.

    """

    subject: str
    resource: CheckResource | None
    results: Mapping[str, bool]


async def check_permissions(
    endpoint: str,
    access_token: str | Secret,
    permissions: str | Sequence[str],
    *,
    resource: CheckResource | None = None,
    transport: HttpTransport | None = None,
) -> CheckPermissionsResult:
    """Ask ``endpoint`` whether the caller holds ``permissions``.

    Sends ``POST`` with the caller's bearer token and a JSON body of
    ``permissions`` (and ``resource`` when given). A redirect is refused, so
    the token never reaches another host.

    4xx and 5xx refusals retain the upstream_status, upstream_code and retry_after_seconds
    on the exception. The local OAuth error and its wire response stay unchanged.

    Example:
        >>> import asyncio, json
        >>> from udibo.oauth2.client import CheckResource, check_permissions
        >>> from udibo.oauth2.http import Request, Response
        >>> from udibo.oauth2.transport import HttpLimits
        >>> class Answer:  # stands in for the real endpoint
        ...     async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        ...         body = {
        ...             "subject": "user-1",
        ...             "resource": {"type": "organization", "id": "org-1"},
        ...             "results": {"posts:write": True},
        ...         }
        ...         return Response(
        ...             status=200,
        ...             headers=(("content-type", "application/json"),),
        ...             body=json.dumps(body).encode(),
        ...         )
        >>> result = asyncio.run(check_permissions(
        ...     "https://tenant.example.com/api/check",
        ...     "access-token",
        ...     ["posts:write"],
        ...     resource=CheckResource(type="organization", id="org-1"),
        ...     transport=Answer(),
        ... ))
        >>> result.results["posts:write"]
        True

    Args:
        endpoint: The check endpoint's absolute URL.
        access_token: The caller's access token.
        permissions: One permission, or several.
        resource: The resource to check on; the credential's own scope when omitted.
        transport: Sends the request; when omitted, an ``AiohttpTransport``
            created and closed for this call, which refuses private addresses.

    Returns:
        The subject, the resource and one ``True`` or ``False`` per asked permission.

    Raises:
        TemporarilyUnavailableError: When the endpoint cannot be reached, times
            out or answers 5xx.
        ServerError: When it refuses the request, redirects, or answers with
            something other than a result for every asked permission about
            the asked resource.

    """
    asked = [permissions] if isinstance(permissions, str) else list(permissions)
    payload: dict[str, object] = {
        "permissions": permissions if isinstance(permissions, str) else asked
    }
    if resource is not None:
        payload["resource"] = {"type": resource.type, "id": resource.id}
    token = access_token.expose() if isinstance(access_token, Secret) else access_token
    request = Request(
        method="POST",
        url=endpoint,
        headers=(("authorization", f"Bearer {token}"), ("content-type", "application/json")),
        body=_json.dumps(payload).encode(),
    )
    owned: AiohttpTransport | None = None
    sender: HttpTransport
    if transport is None:
        owned = sender = AiohttpTransport()
    else:
        sender = transport
    try:
        response = await _http.send_guarded(
            sender,
            request,
            _WHAT,
            timeout=_http.REQUEST_TIMEOUT,
        )
    finally:
        if owned is not None:
            await owned.aclose()
    if not response.ok:
        raise _refusal(response)
    return _read_answer(_http.receive_json(response, _WHAT), asked, resource)


def _refusal(response: Response) -> OAuth2Error:
    status = response.status
    error = (
        TemporarilyUnavailableError(f"check endpoint answered {status}")
        if status >= 500
        else ServerError(f"check request refused: {status}")
    )
    identifier = None
    seconds = None
    delay = response.header("retry-after")
    if delay and re.fullmatch(r"[0-9]{1,9}", delay):
        seconds = int(delay)
    if len(response.body) <= _http.MAX_RESPONSE_BYTES:
        try:
            body = _json.loads(response.body.decode())
        except ValueError:
            body = None
        if isinstance(body, dict):
            code = cast("dict[str, object]", body).get("error")
            if isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", code):
                identifier = code
    error._record_refusal(status, identifier, seconds)  # pyright: ignore[reportPrivateUsage]
    return upstream(error)


def _malformed(message: str) -> OAuth2Error:
    return upstream(ServerError(f"the check endpoint's answer {message}"))


def _read_answer(
    answer: dict[str, object], asked: list[str], resource: CheckResource | None
) -> CheckPermissionsResult:
    subject = answer.get("subject")
    if not isinstance(subject, str) or not subject:
        raise _malformed("has no subject")
    answered = answer.get("resource")
    matches: bool
    if resource is None:
        matches = answered is None
    elif isinstance(answered, dict):
        named: dict[str, object] = answered  # pyright: ignore[reportUnknownVariableType]
        matches = named.get("type") == resource.type and named.get("id") == resource.id
    else:
        matches = False
    if not matches:
        raise _malformed("covers a different resource than the one asked about")
    answers = answer.get("results")
    if not isinstance(answers, dict):
        raise _malformed("has no results object")
    results: dict[str, bool] = {}
    for permission in asked:
        held = answers.get(permission)  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
        if not isinstance(held, bool):
            raise _malformed("has no true or false result for an asked permission")
        results[permission] = held
    return CheckPermissionsResult(
        subject=subject,
        resource=None if resource is None else CheckResource(resource.type, resource.id),
        results=MappingProxyType(results),
    )

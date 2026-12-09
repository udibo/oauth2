"""The JSON answers of the identity routes, shared with the Django and Flask adapters."""

from __future__ import annotations

from typing import Final

from udibo.oauth2 import _json
from udibo.oauth2.http import Response
from udibo.oauth2.identity.errors import identity_error_status


def json_response(status: int, body: object) -> Response:
    """A JSON response."""
    return Response(
        status=status,
        headers=(("content-type", "application/json"),),
        body=_json.dumps(body).encode("utf-8"),
    )


def error(code: str, status: int | None = None) -> Response:
    """``{"error": code}`` with ``status``, or the code's identity status."""
    return json_response(identity_error_status(code) if status is None else status, {"error": code})


TOO_LARGE: Final = error("invalid_request", 413)
"""What a body past the routes' ``max_body_bytes`` is answered."""

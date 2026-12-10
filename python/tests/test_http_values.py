"""The immutable Request and Response values."""

from __future__ import annotations

import dataclasses
from typing import Any, cast

import pytest

from udibo.oauth2.http import Request, Response, normalize_headers


def test_headers_keep_order_and_repeats_with_lowercase_names() -> None:
    response = Response(
        status=200,
        headers=(
            ("Set-Cookie", "a=1"),
            ("X-Thing", " one "),
            ("set-cookie", "b=2"),
            ("x-thing", "two"),
        ),
    )
    assert response.headers == (
        ("set-cookie", "a=1"),
        ("x-thing", "one"),
        ("set-cookie", "b=2"),
        ("x-thing", "two"),
    )
    assert response.header_values("SET-COOKIE") == ("a=1", "b=2")
    assert response.header("X-Thing") == "one, two"
    assert response.header("missing") is None


def test_set_cookie_is_never_joined() -> None:
    response = Response(status=200, headers=(("set-cookie", "a=1"), ("set-cookie", "b=2")))
    with pytest.raises(ValueError, match="header_values"):
        response.header("Set-Cookie")


def test_a_mapping_becomes_pairs() -> None:
    assert normalize_headers({"Content-Type": "text/plain"}) == (("content-type", "text/plain"),)


@pytest.mark.parametrize(
    "value", ["a\r\nInjected: 1", "a\nb", "a\x00b", "a\x01b", "a\x7fb", "\u20ac", "\ud800"]
)
def test_refuses_a_control_character_or_a_value_outside_latin1(value: str) -> None:
    with pytest.raises(ValueError, match="control character"):
        Request(method="GET", url="https://example.com/", headers=(("x", value),))


@pytest.mark.parametrize("name", ["", "bad name", "bad:name", "é"])
def test_refuses_a_header_name_that_is_not_a_token(name: str) -> None:
    with pytest.raises(ValueError, match="header name"):
        normalize_headers(((name, "v"),))


def test_refuses_non_text_headers() -> None:
    with pytest.raises(TypeError):
        normalize_headers(cast("Any", ((b"x", "v"),)))


@pytest.mark.parametrize("method", ["", "GE T", "GET\r\n"])
def test_refuses_a_method_that_is_not_a_token(method: str) -> None:
    with pytest.raises(ValueError, match="method"):
        Request(method=method, url="https://example.com/")


def test_keeps_tabs_and_latin1_in_values() -> None:
    assert normalize_headers((("x", "a\tb \xe9"),)) == (("x", "a\tb \xe9"),)


@pytest.mark.parametrize("status", [99, 600, True, 200.0])
def test_refuses_a_status_out_of_range(status: float) -> None:
    with pytest.raises(ValueError, match="status"):
        Response(status=cast("int", status))


def test_values_are_frozen_and_copy_a_mutable_body() -> None:
    body = bytearray(b"abc")
    request = Request(method="POST", url="https://example.com/", body=cast("bytes", body))
    body[0] = 0
    assert request.body == b"abc"
    with pytest.raises(dataclasses.FrozenInstanceError):
        request.method = "GET"  # type: ignore[misc]  # pyright: ignore[reportAttributeAccessIssue]
    assert "abc" not in repr(request)


def test_ok_is_2xx() -> None:
    assert Response(status=204).ok
    assert not Response(status=302).ok


def test_repr_redacts_credential_headers_and_leaves_out_the_body() -> None:
    request = Request(
        method="POST",
        url="https://api.example/x?code=secret-code#secret-fragment",
        headers=(
            ("X-CSRF", "secret-csrf"),
            ("Authorization", "Bearer secret-at"),
            ("Proxy-Authorization", "Basic c2VjcmV0"),
            ("Cookie", "sid=secret-sid"),
            ("DPoP", "secret.proof.jws"),
            ("X-Admin-Token", "secret-admin"),
            ("Accept", "application/json"),
        ),
        body=b"client_secret=secret-body",
    )
    response = Response(
        status=302,
        headers=(
            ("Set-Cookie", "sid=secret-sid"),
            ("Location", "https://app.example/cb?code=secret-code&state=s"),
            ("Vary", "Cookie"),
        ),
        body=b"secret",
    )
    for shown in (repr(request), str(request), repr(response)):
        assert "secret" not in shown
        assert "[REDACTED]" in shown
    assert "application/json" in repr(request)
    assert "'https://api.example/x?[REDACTED]'" in repr(request)
    assert "('location', 'https://app.example/cb?[REDACTED]')" in repr(response)
    assert "'https://api.example/y'" in repr(Request(method="GET", url="https://api.example/y"))
    assert "('vary', 'Cookie')" in repr(response)
    assert request.header("authorization") == "Bearer secret-at", "only the repr is redacted"

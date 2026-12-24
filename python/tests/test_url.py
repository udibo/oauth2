"""safe_return_to and login_continuation, ported from the TypeScript tests."""

from __future__ import annotations

import functools
import math

import pytest

from udibo.oauth2.url import DEFAULT_MAX_RETURN_TO_LENGTH, login_continuation, safe_return_to


def test_accepts_same_origin_paths() -> None:
    assert safe_return_to("/dashboard") == "/dashboard"
    assert safe_return_to("/a/b?c=d#e") == "/a/b?c=d#e"
    assert safe_return_to("/café") == "/café"
    assert safe_return_to("/a/b?q=é#é") == "/a/b?q=é#é"
    assert safe_return_to("/@evil.example") == "/@evil.example"
    assert safe_return_to("/ /evil.example") == "/ /evil.example"
    for encoded in (
        "/%09/evil.example",
        "/%0d/evil.example",
        "/%0a/evil.example",
        "/%2F/evil.example",
    ):
        assert safe_return_to(encoded) == encoded


@pytest.mark.parametrize(
    "value",
    [
        "https://evil.com",
        "http://evil.com/path",
        "//evil.com",
        "/\\evil.com",
        "//safe-return-to.invalid/x",
        "/\\safe-return-to.invalid/x",
        None,
        "",
        "relative/path",
        "/..//evil.example",
        "//[",
        "/\ud800",
    ],
)
def test_rejects_unsafe_values(value: str | None) -> None:
    assert safe_return_to(value) == "/"
    assert safe_return_to(value, "/home") == "/home"


@pytest.mark.parametrize("control", ["\t", "\r", "\n", "\x00", "\x7f", "\x0b", "\x0c"])
def test_rejects_control_characters(control: str) -> None:
    assert safe_return_to(f"/{control}/evil.example") == "/"
    assert safe_return_to(f"/{control}\\evil.example") == "/"
    assert safe_return_to(f"/dashboard{control}?a=b") == "/"
    assert safe_return_to(f"/{control}/evil.example", "/home") == "/home"


def test_length_limit_counts_utf16_code_units() -> None:
    at_limit = "/" + "a" * (DEFAULT_MAX_RETURN_TO_LENGTH - 1)
    assert safe_return_to(at_limit) == at_limit
    assert safe_return_to(at_limit + "a", "/home") == "/home"
    assert safe_return_to("/abcdef", "/home", max_length=6) == "/home"
    assert safe_return_to("/abcde", "/home", max_length=6) == "/abcde"
    long = "/" + "a" * 10_000
    assert safe_return_to(long, max_length=math.inf) == long
    # One astral character is two UTF-16 code units.
    assert safe_return_to("/\U0001f600", max_length=2) == "/"
    assert safe_return_to("/\U0001f600", max_length=3) == "/\U0001f600"


continuation = functools.partial(
    login_continuation,
    authorize_endpoint="/api/oauth2/authorize",
    login_path="/auth/login",
    default_return_to="/home",
)


def test_login_continuation() -> None:
    url = "/api/oauth2/authorize?response_type=code&state=abc"
    assert continuation(url) == url
    assert (
        continuation("/api/oauth2/authorized-devices")
        == "/auth/login?return_to=%2Fapi%2Foauth2%2Fauthorized-devices"
    )
    assert continuation("/dashboard") == "/auth/login?return_to=%2Fdashboard"
    assert continuation("https://evil.example/x") == "/auth/login?return_to=%2Fhome"
    assert continuation(None) == "/auth/login?return_to=%2Fhome"
    assert continuation("/\t/evil.example") == "/auth/login?return_to=%2Fhome"
    assert continuation("/dashboard", max_return_to_length=5) == "/auth/login?return_to=%2Fhome"
    assert continuation("/" + "a" * 2048) == "/auth/login?return_to=%2Fhome"
    absolute = "/oauth2/authorize?x=1"
    assert (
        login_continuation(absolute, authorize_endpoint="https://idp.example/oauth2/authorize")
        == absolute
    )
    assert (
        login_continuation("/api/oauth2/authorize?x=1")
        == "/auth/login?return_to=%2Fapi%2Foauth2%2Fauthorize%3Fx%3D1"
    )
    assert login_continuation("/a b!'()*~") == "/auth/login?return_to=%2Fa%20b!'()*~"
    with pytest.raises(ValueError, match="not a URL"):
        login_continuation("/x", authorize_endpoint="http://[")

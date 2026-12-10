"""Ported from ``typescript/src/adapters/hono/bff/cookie-prefix.test.ts``, with the cookie jar.

The jar replays ``conformance/vectors/bff-cookie-header.json``.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from udibo.oauth2.bff import MAX_COOKIE_AGE, CookieJar, CookieOptions, SameSite
from udibo.oauth2.bff._cookie_names import resolve_attributes, resolve_cookie_name
from udibo.oauth2.http import Request

from ._shared import vector

COOKIE_HEADER = vector("bff-cookie-header.json")
CONSEQUENCE = "the session would silently never persist"


def resolve(options: CookieOptions | None, name: str | None = None) -> str:
    if name is not None:
        options = CookieOptions(
            name=name,
            path=options.path if options else None,
            secure=options.secure if options else True,
            same_site=options.same_site if options else None,
            domain=options.domain if options else None,
        )
    return resolve_cookie_name(
        options, resolve_attributes(options, SameSite.LAX), "oauth2_session", CONSEQUENCE
    )


class TestResolveCookieName:
    def test_prefixes_the_default_name_only_when_the_attributes_allow_it(self) -> None:
        assert resolve(None) == "__Host-oauth2_session"
        assert resolve(CookieOptions(secure=False)) == "oauth2_session"
        assert resolve(CookieOptions(path="/app")) == "oauth2_session"
        assert resolve(CookieOptions(domain="example.com")) == "oauth2_session"

    def test_keeps_an_explicit_name_the_attributes_satisfy(self) -> None:
        assert resolve(CookieOptions(), "__Host-sess") == "__Host-sess"
        assert resolve(CookieOptions(path="/app"), "__Secure-sess") == "__Secure-sess"
        assert resolve(CookieOptions(secure=False), "sess") == "sess"

    def test_refuses_a_prefixed_name_the_attributes_contradict(self) -> None:
        with pytest.raises(ValueError, match="cookie secure is False"):
            resolve(CookieOptions(secure=False), "__Host-sess")
        with pytest.raises(ValueError, match=r"cookie domain is 'example\.com'"):
            resolve(CookieOptions(domain="example.com"), "__host-sess")
        with pytest.raises(ValueError, match="cookie path is '/app'"):
            resolve(CookieOptions(path="/app"), "__Host-sess")
        with pytest.raises(ValueError, match='"__Secure-" prefix'):
            resolve(CookieOptions(secure=False), "__Secure-sess")
        with pytest.raises(ValueError, match='"__Secure-" prefix'):
            resolve(CookieOptions(secure=False), "__SECURE-sess")

    @pytest.mark.parametrize("name", [None, "sess", "__Host-sess"])
    def test_refuses_same_site_none_without_secure_whatever_the_name(
        self, name: str | None
    ) -> None:
        with pytest.raises(ValueError, match=CONSEQUENCE) as raised:
            resolve(CookieOptions(secure=False, same_site=SameSite.NONE), name)
        assert 'cookie same_site is "None"' in str(raised.value)

    def test_allows_none_on_a_secure_cookie_and_lax_or_strict_on_an_insecure_one(self) -> None:
        assert resolve(CookieOptions(same_site=SameSite.NONE)) == "__Host-oauth2_session"
        assert resolve(CookieOptions(secure=False, same_site=SameSite.LAX)) == "oauth2_session"
        assert resolve(CookieOptions(secure=False, same_site=SameSite.STRICT)) == "oauth2_session"

    def test_refuses_an_unknown_same_site(self) -> None:
        with pytest.raises(ValueError, match="SameSite"):
            resolve(CookieOptions(same_site="none"))  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]

    @pytest.mark.parametrize("name", ["", "bad name", "semi;colon", "café", "a=b"])
    def test_refuses_a_name_that_is_not_a_token(self, name: str) -> None:
        with pytest.raises(ValueError, match="not a valid token"):
            resolve(CookieOptions(), name)

    @pytest.mark.parametrize(
        "options",
        [CookieOptions(path="/a;b"), CookieOptions(domain="x.example\r\nSet-Cookie: y")],
    )
    def test_refuses_attributes_that_would_split_the_header(self, options: CookieOptions) -> None:
        with pytest.raises(ValueError, match="must be printable ASCII"):
            resolve(options)


class TestResolveAttributeSyntax:
    @pytest.mark.parametrize(
        "options",
        [
            CookieOptions(path=""),
            CookieOptions(path="auth"),
            CookieOptions(domain="\u20ac.example"),
            CookieOptions(path="/a\x00"),
        ],
    )
    def test_refuses_attributes_a_header_cannot_carry(self, options: CookieOptions) -> None:
        with pytest.raises(ValueError, match=r"cookie (path|domain)"):
            resolve(options)


class TestResolveAttributes:
    def test_defaults_to_a_secure_host_bound_root_path_cookie(self) -> None:
        attributes = resolve_attributes(None, SameSite.LAX)
        assert (attributes.secure, attributes.path, attributes.domain) == (True, "/", None)
        assert attributes.same_site is SameSite.LAX
        assert attributes.http_only is True

    def test_treats_an_empty_domain_as_host_bound(self) -> None:
        assert resolve_attributes(CookieOptions(domain=""), SameSite.LAX).domain is None


class TestCookieJarGet:
    @pytest.mark.parametrize("case", COOKIE_HEADER["cases"], ids=lambda case: case["name"])
    def test_reads_the_vector(self, case: dict[str, Any]) -> None:
        assert CookieJar([case["cookie"]]).get(case["cookie_name"]) == case["value"]

    def test_joins_several_cookie_headers(self) -> None:
        request = Request(
            method="GET",
            url="https://app.example/",
            headers=(("cookie", "a=1"), ("cookie", "sid=two")),
        )
        jar = CookieJar.from_request(request)
        assert (jar.get("a"), jar.get("sid")) == ("1", "two")

    def test_reads_nothing_without_a_cookie_header(self) -> None:
        assert CookieJar().get("sid") is None
        assert CookieJar([""]).get("sid") is None

    def test_refuses_a_bare_string(self) -> None:
        with pytest.raises(TypeError):
            CookieJar("sid=1")

    def test_does_not_see_cookies_set_during_the_request(self) -> None:
        jar = CookieJar(["sid=old"])
        jar.set("sid", "new")
        assert jar.get("sid") == "old"

    def test_a_lone_quote_is_malformed_so_a_later_cookie_wins(self) -> None:
        assert CookieJar(['a="; a=b']).get("a") == "b"
        assert CookieJar(['a="']).get("a") is None

    def test_hides_cookie_values_from_repr(self) -> None:
        assert "secret" not in repr(CookieJar(["sid=secret"]))


class TestCookieJarSet:
    def test_writes_attributes_in_order(self) -> None:
        jar = CookieJar()
        jar.set("sid", "v", max_age=timedelta(seconds=1.2), domain="example.com", path="/app")
        assert jar.set_cookie_headers == (
            "sid=v; Max-Age=2; Domain=example.com; Path=/app; HttpOnly; Secure; SameSite=Lax",
        )

    def test_encodes_the_value_as_encode_uri_component(self) -> None:
        jar = CookieJar()
        jar.set("sid", "a b;c=é-_.!~*'()", secure=False, http_only=False)
        assert jar.set_cookie_headers == ("sid=a%20b%3Bc%3D%C3%A9-_.!~*'(); Path=/; SameSite=Lax",)

    def test_writes_a_prefixed_cookie_its_attributes_satisfy(self) -> None:
        jar = CookieJar()
        jar.set("__Host-sid", "v", same_site=SameSite.NONE)
        jar.set("__Secure-sid", "v", path="/app", domain="example.com")
        assert len(jar.set_cookie_headers) == 2

    def test_caps_max_age_at_400_days(self) -> None:
        jar = CookieJar()
        jar.set("sid", "v", max_age=timedelta(days=500))
        assert f"Max-Age={int(MAX_COOKIE_AGE.total_seconds())};" in jar.set_cookie_headers[0]

    def test_deletes_with_an_empty_value_and_zero_max_age(self) -> None:
        jar = CookieJar()
        jar.delete("sid", same_site=SameSite.STRICT)
        assert jar.set_cookie_headers == (
            "sid=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Strict",
        )

    @pytest.mark.parametrize(
        ("name", "kwargs", "message"),
        [
            ("bad name", {}, "not a valid token"),
            ("sid", {"path": "/;x"}, "path must be printable ASCII"),
            ("sid", {"path": "/a\x00"}, "path must be printable ASCII"),
            ("sid", {"path": "/a\x7f"}, "path must be printable ASCII"),
            ("sid", {"path": ""}, "path must start with '/'"),
            ("sid", {"path": "app"}, "path must start with '/'"),
            ("sid", {"domain": "a\nb"}, "domain must be printable ASCII"),
            ("sid", {"domain": "\u20ac.com"}, "domain must be printable ASCII"),
            ("__Host-sid", {"secure": False}, "cookie secure is False"),
            ("__host-sid", {"domain": "example.com"}, "cookie domain is 'example.com'"),
            ("__Host-sid", {"path": "/a"}, "cookie path is '/a'"),
            ("__SECURE-sid", {"secure": False}, "cookie secure is False"),
            ("sid", {"secure": False, "same_site": SameSite.NONE}, "requires Secure"),
            ("sid", {"max_age": timedelta(seconds=-1)}, "must not be negative"),
        ],
    )
    def test_refuses_what_would_break_the_header(
        self, name: str, kwargs: dict[str, Any], message: str
    ) -> None:
        jar = CookieJar()
        with pytest.raises(ValueError, match=message):
            jar.set(name, "v", **kwargs)
        assert jar.set_cookie_headers == ()

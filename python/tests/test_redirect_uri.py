"""Redirect URI matching, wildcard registration checks, resource indicators and the PSL."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

from tests._shared import vector
from udibo.oauth2 import InvalidTargetError
from udibo.oauth2._url import parse_url
from udibo.oauth2.server import (
    RedirectUriPatternRule,
    check_redirect_uri_pattern,
    is_redirect_uri_pattern,
    match_redirect_uri,
)
from udibo.oauth2.server._resource_indicator import is_resource_indicator, resource_indicator_of
from udibo.oauth2.server.public_suffix import PUBLIC_SUFFIX_LIST_INFO, is_public_suffix

REDIRECT = vector("redirect-uri.json")
RESOURCE = vector("resource-indicator.json")


def ids(cases: list[dict[str, Any]]) -> list[str]:
    return [case["name"] for case in cases]


@pytest.mark.parametrize("case", REDIRECT["cases"], ids=ids(REDIRECT["cases"]))
def test_redirect_uri_vectors(case: dict[str, Any]) -> None:
    psl = is_public_suffix if case["public_suffix_list"] else None
    assert match_redirect_uri(case["registered"], case["redirect_uri"], psl) == case["match"]


@pytest.mark.parametrize("case", RESOURCE["cases"], ids=ids(RESOURCE["cases"]))
def test_resource_indicator_vectors(case: dict[str, Any]) -> None:
    assert is_resource_indicator(case["value"]) is case["valid"]
    if case["valid"]:
        assert resource_indicator_of([case["value"]]) == case["value"]
    else:
        with pytest.raises(InvalidTargetError):
            resource_indicator_of([case["value"]])


def test_resource_indicator_of_refuses_repeats_and_non_strings() -> None:
    assert resource_indicator_of([]) is None
    for values in (["https://a.example", "https://a.example"], [b"https://a.example"], [None]):
        with pytest.raises(InvalidTargetError):
            resource_indicator_of(values)


def test_resource_indicator_ignores_case_folding_beyond_ascii() -> None:
    # re.IGNORECASE would let the Kelvin sign stand in for "k".
    assert is_resource_indicator("https://[v1.k]/") is True
    assert is_resource_indicator("https://[v1.\u212a]/") is False
    assert is_resource_indicator("https://[\ud800]/") is False


@pytest.mark.parametrize(
    ("pattern", "rule"),
    [
        ("https://*.example.com:bad/cb", RedirectUriPatternRule.SYNTAX),
        ("http://*.myorg.example.com/cb", RedirectUriPatternRule.SCHEME),
        ("https://*-*.myorg.example.com/cb", RedirectUriPatternRule.WILDCARD_COUNT),
        ("https://*..example.com/cb", RedirectUriPatternRule.SYNTAX),
        ("https://app.myorg.example.com/*", RedirectUriPatternRule.WILDCARD_PLACEMENT),
        ("https://app.*.example.com/cb", RedirectUriPatternRule.WILDCARD_PLACEMENT),
        ("https://*.github.io/cb", RedirectUriPatternRule.PARENT_DOMAIN),
        ("https://*.r.appspot.com/cb", RedirectUriPatternRule.PARENT_DOMAIN),
        ("https://*.com/cb", RedirectUriPatternRule.PARENT_DOMAIN),
    ],
)
def test_check_redirect_uri_pattern_refusals(pattern: str, rule: RedirectUriPatternRule) -> None:
    violation = check_redirect_uri_pattern(pattern, is_public_suffix)
    assert violation is not None
    assert violation.rule is rule
    assert pattern in violation.message


def test_check_redirect_uri_pattern_accepts_and_needs_a_list() -> None:
    assert check_redirect_uri_pattern("https://app.example.com/cb") is None
    assert (
        check_redirect_uri_pattern("https://myapp-*.myorg.example.com/cb", is_public_suffix) is None
    )
    assert check_redirect_uri_pattern("https://*.myorg.github.io/cb", is_public_suffix) is None
    violation = check_redirect_uri_pattern("https://myapp-*.myorg.example.com/cb")
    assert violation is not None
    assert violation.rule is RedirectUriPatternRule.PARENT_DOMAIN
    assert is_redirect_uri_pattern("https://a*") is True
    assert is_redirect_uri_pattern("https://a") is False


@pytest.mark.parametrize(
    ("registered", "requested", "expected"),
    [
        # Port, userinfo, query and fragment must agree with the pattern.
        ("https://*.myorg.example.com/cb", "https://a.myorg.example.com:8443/cb", None),
        ("https://*.myorg.example.com:8443/cb", "https://a.myorg.example.com:8443/cb", "same"),
        ("https://*.myorg.example.com/cb", "https://u@a.myorg.example.com/cb", None),
        ("https://*.myorg.example.com/cb", "https://a.myorg.example.com/cb?x", None),
        ("https://*.myorg.example.com/cb", "https://a.myorg.example.com./cb", None),
        ("https://*.myorg.example.com/cb", "https://a.myorg.example.org/cb", None),
        ("https://*.myorg.example.com/cb", "https://myorg.example.com/cb", None),
        ("https://*.myorg.example.com/cb", "not a url", None),
        # Hosts compare after WHATWG normalization: case and IDNA.
        ("https://APP-*.MyOrg.Example.com/cb", "https://app-1.myorg.example.com/cb", "same"),
        ("https://*.bücher.example/cb", "https://a.xn--bcher-kva.example/cb", "same"),
        # Loopback literals compare as written; only the port may differ.
        ("http://127.0.0.1/cb", "http://127.0.0.1:1/cb?x", None),
        ("http://127.0.0.1/cb", "https://127.0.0.1:1/cb", None),
        ("http://127.0.0.1/cb", "http://u@127.0.0.1:1/cb", None),
        ("http://127.0.0.1/cb", "http://127.0.0.2:1/cb", None),
        ("http://[::1]/cb", "http://[0:0::1]:9/cb", None),
        ("not a url", "http://127.0.0.1:1/cb", None),
    ],
)
def test_match_redirect_uri_edges(registered: str, requested: str, expected: str | None) -> None:
    want = registered if expected == "same" else None
    assert match_redirect_uri([registered], requested, is_public_suffix) == want


def assert_public_suffixes(domains: list[str], expected: bool) -> None:
    for domain in domains:
        assert is_public_suffix(domain) is expected, domain


def test_public_suffix_classification() -> None:
    assert_public_suffixes(["com", "net", "co.uk", "in-addr.arpa"], True)
    assert_public_suffixes(["example.com", "example.co.uk", "www.example.com"], False)
    assert_public_suffixes(
        [
            "deno.net",
            "vercel.app",
            "pages.dev",
            "github.io",
            "s3.amazonaws.com",
            "s3.us-east-1.amazonaws.com",
            "blob.core.windows.net",
            "eu-west-1.elasticbeanstalk.com",
            "deed.page",
            "ferrite.run",
            "threadedstack.dev",
            "uk.app",
            "usercontent.me",
        ],
        True,
    )
    assert_public_suffixes(
        ["myorg.deno.net", "myuser.github.io", "mybucket.s3.amazonaws.com"], False
    )
    assert_public_suffixes(
        ["ck", "foo.ck", "x.r.appspot.com", "tenant.loop32.app", "team.strw.app"], True
    )
    assert_public_suffixes(
        ["x.foo.ck", "r.appspot.com", "app.tenant.loop32.app", "strw.app"], False
    )
    assert_public_suffixes(["www.ck", "anything.www.ck"], False)
    assert is_public_suffix("notarealtldanywhere") is True
    assert is_public_suffix("example.notarealtldanywhere") is False


def test_public_suffix_normalization_fails_closed() -> None:
    assert_public_suffixes(["CO.UK", "co.uk.", "Deno.NET."], True)
    assert_public_suffixes(["公司.cn", "xn--55qx5d.cn", "рф", "xn--p1ai"], True)
    assert_public_suffixes(["example.рф", "example.公司.cn"], False)
    assert_public_suffixes(["", ".", "a..b", ".example.com", "a b", "\ud800.com"], True)


def test_public_suffix_snapshot_matches_typescript() -> None:
    script = Path(__file__).resolve().parents[1] / "scripts" / "public_suffix.py"
    spec = importlib.util.spec_from_file_location("public_suffix_script", script)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    assert module.TARGET.read_text(encoding="utf-8") == module.render(), (
        "run: uv run python scripts/public_suffix.py"
    )
    assert (
        PUBLIC_SUFFIX_LIST_INFO.rule_count
        == len(module.render().split("RULES")[1].splitlines()) - 2
    )
    assert len(PUBLIC_SUFFIX_LIST_INFO.sha256) == 64


@pytest.mark.parametrize(
    "url",
    [
        "https://xn--*.myorg.example.com/cb",
        "https://xn--zz.x.com/",
        "https://*.xn--.com/",
        "https://xn--a.com/",
    ],
)
def test_invalid_punycode_hosts_are_refused_as_node_does(url: str) -> None:
    assert parse_url(url) is None


def test_valid_ace_labels_still_parse() -> None:
    for url in (
        "https://xn--p1ai.x.com/",
        "https://xn--abc-.x.com/",
        "https://xn--bcher-kva.example/",
    ):
        assert parse_url(url) is not None, url
    # Only special schemes have domain hosts.
    assert parse_url("foo://xn--zz/") is not None


def test_invalid_punycode_patterns_never_register_or_match() -> None:
    violation = check_redirect_uri_pattern("https://xn--*.myorg.example.com/cb", is_public_suffix)
    assert violation is not None
    assert violation.rule is RedirectUriPatternRule.SYNTAX
    registered = ["https://xn--*.myorg.example.com/cb"]
    assert (
        match_redirect_uri(registered, "https://xn--p1ai.myorg.example.com/cb", is_public_suffix)
        is None
    )

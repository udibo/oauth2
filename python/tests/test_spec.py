"""Compare the package with the shared spec files."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tests._shared import spec
from udibo import oauth2
from udibo.oauth2 import defaults, endpoints, errors
from udibo.oauth2.client._http import REQUEST_TIMEOUT
from udibo.oauth2.clock import is_jwt_expired, is_past
from udibo.oauth2.presence import ABSENT
from udibo.oauth2.server.jwks_token_reader import DEFAULT_JWKS_FETCH_TIMEOUT

ERRORS = spec("errors.yaml")
DEFAULTS = spec("defaults.yaml")
ENDPOINTS = spec("endpoints.yaml")
SCOPE = spec("scope.yaml")
EXPIRY = spec("expiry.yaml")
TEXT = spec("text.yaml")


def test_error_codes_match_the_spec() -> None:
    listed = [entry["code"] for entry in ERRORS["errors"]]
    assert [str(code) for code in oauth2.ErrorCode] == listed
    for entry in ERRORS["errors"]:
        code = oauth2.ErrorCode(entry["code"])
        row = errors._SPEC[code]  # pyright: ignore[reportPrivateUsage]
        assert row.status == entry["status"]
        assert row.title == entry["title"]
        assert row.bearer_challenge is entry["bearer_challenge"]
        assert row.dpop_challenge is entry["dpop_challenge"]
        assert row.headers == tuple(name.lower() for name in entry.get("headers", []))
        error = oauth2.OAuth2Error(code=code)
        assert (error.status, error.title) == (entry["status"], entry["title"])
        assert error.description == entry["default_description"]
        has_class = type(error) is not oauth2.OAuth2Error
        assert has_class is entry["error_type"], code


def test_error_response_headers_match_the_spec() -> None:
    names = {
        header["name"].lower()
        for response in ERRORS["responses"].values()
        for header in response["headers"]
    }
    assert names == errors.RESPONSE_ERROR_HEADERS


def test_defaults_match_the_spec() -> None:
    names = {
        "authorization_code_lifetime": defaults.DEFAULT_AUTHORIZATION_CODE_LIFETIME,
        "access_token_lifetime": defaults.DEFAULT_ACCESS_TOKEN_LIFETIME,
        "refresh_token_lifetime": defaults.DEFAULT_REFRESH_TOKEN_LIFETIME,
        "device_code_lifetime": defaults.DEFAULT_DEVICE_CODE_LIFETIME,
        "device_code_interval": defaults.DEFAULT_DEVICE_CODE_INTERVAL,
        "pbkdf2_iterations": defaults.DEFAULT_PBKDF2_ITERATIONS,
        "pbkdf2_legacy_iterations": defaults.DEFAULT_PBKDF2_LEGACY_ITERATIONS,
        "max_request_body_bytes": defaults.DEFAULT_MAX_REQUEST_BODY_BYTES,
        "max_token_body_bytes": defaults.DEFAULT_MAX_TOKEN_BODY_BYTES,
        "max_response_bytes": defaults.DEFAULT_MAX_RESPONSE_BYTES,
        "max_key_set_bytes": defaults.DEFAULT_MAX_KEY_SET_BYTES,
        "max_id_token_bytes": defaults.DEFAULT_MAX_ID_TOKEN_BYTES,
        "max_access_token_bytes": defaults.DEFAULT_MAX_ACCESS_TOKEN_BYTES,
        "resource_server_clock_skew": defaults.DEFAULT_RESOURCE_SERVER_CLOCK_SKEW,
        "jwks_token_reader_clock_skew": defaults.DEFAULT_JWKS_TOKEN_READER_CLOCK_SKEW,
        "id_token_clock_tolerance": defaults.DEFAULT_ID_TOKEN_CLOCK_TOLERANCE,
        "request_timeout": timedelta(seconds=REQUEST_TIMEOUT),
        "jwks_fetch_timeout": DEFAULT_JWKS_FETCH_TIMEOUT,
        "realm": defaults.DEFAULT_REALM,
        "discovery_cache_control": defaults.DEFAULT_DISCOVERY_CACHE_CONTROL,
        "jwks_cache_control": defaults.DEFAULT_JWKS_CACHE_CONTROL,
    }
    assert {entry["name"] for entry in DEFAULTS["defaults"]} == set(names)
    assert len(names) == len(defaults.__all__) + 2  # the two timeouts live by their users
    for entry in DEFAULTS["defaults"]:
        ours = names[entry["name"]]
        if entry["unit"] == "seconds":
            assert ours == timedelta(seconds=entry["value"]), entry["name"]
        else:
            assert ours == entry["value"], entry["name"]


def test_endpoints_match_the_spec() -> None:
    assert [str(key) for key in endpoints.ENDPOINTS] == [e["key"] for e in ENDPOINTS["endpoints"]]
    for entry in ENDPOINTS["endpoints"]:
        row = endpoints.ENDPOINTS[endpoints.Endpoint(entry["key"])]
        assert row.path == entry["path"]
        assert row.methods == tuple(entry["methods"])
        assert row.metadata_field == entry.get("metadata_field")


def test_scope_rules_are_known() -> None:
    assert {rule["id"] for rule in SCOPE["rules"]} == {
        "scope-syntax",
        "scope-set",
        "scope-vocabulary",  # enforced by the authorization server (#700)
        "scope-parse-errors",
        "scope-satisfaction",
        "scope-empty-grant",  # replayed by the conformance scenarios
        "scope-blank-parameter",  # replayed by the conformance scenarios
    }


@pytest.mark.parametrize("case", SCOPE["cases"])
def test_scope_satisfaction(case: dict[str, Any]) -> None:
    granted = oauth2.Scope(case["granted"]) if "granted" in case else None
    predicate: oauth2.ScopePredicate | None = (
        None if case["predicate"] == "containment" else (lambda _g, _r: True)
    )
    assert (
        oauth2.scope_satisfies(granted, oauth2.Scope(case["required"]), predicate)
        is case["satisfied"]
    )


def _at(milliseconds: int) -> datetime:
    return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=milliseconds)


@pytest.mark.parametrize("case", EXPIRY["cases"])
def test_expiry(case: dict[str, Any]) -> None:
    now = _at(case["now_ms"])
    skew = case.get("skew_seconds", 0)
    if case["kind"] == "jwt":
        exp = case.get("exp", ABSENT)
        expired = is_jwt_expired(exp, now, skew_seconds=skew, required=case.get("required", True))
    else:
        expired = is_past(_at(case["expires_at_ms"]), now, skew_seconds=skew)
        assert is_past(case["expires_at_ms"], now, skew_seconds=skew) is case["expired"]
    assert expired is case["expired"]


def test_text_rules_are_known() -> None:
    assert {rule["id"] for rule in TEXT["rules"]} == {
        "text-whitespace",
        "identifier-kind",
        "email-fold",
        "form-decode",
        "non-negative-integer",
        "basic-credentials",
        "length-units",  # applied where DPoP (#698) and the BFF (#705) count lengths
    }

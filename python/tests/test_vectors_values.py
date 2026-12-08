"""Replay the value-layer vectors row by row."""

from __future__ import annotations

from typing import Any

import pytest

from tests._shared import vector
from udibo import oauth2
from udibo.oauth2 import pkce, text

SCOPE = vector("scope.json")
TEXT = vector("text.json")
BASIC = vector("basic-auth.json")
GRANT = vector("grant-type.json")
PKCE = vector("pkce.json")
ERRORS = vector("error-responses.json")


def ids(cases: list[dict[str, Any]]) -> list[str]:
    return [case["name"] for case in cases]


@pytest.mark.parametrize("case", SCOPE["cases"], ids=ids(SCOPE["cases"]))
def test_scope(case: dict[str, Any]) -> None:
    if case["tokens"] is None:
        with pytest.raises(oauth2.ScopeSyntaxError):
            oauth2.Scope(case["input"])
        return
    scope = oauth2.Scope(case["input"])
    assert list(scope) == case["tokens"]
    assert str(scope) == " ".join(case["tokens"])
    assert oauth2.Scope.from_tokens(case["tokens"]) == scope


@pytest.mark.parametrize("case", TEXT["identifiers"], ids=ids(TEXT["identifiers"]))
def test_identifiers(case: dict[str, Any]) -> None:
    assert text.classify_identifier(case["input"]) == (case["kind"], case["value"])


@pytest.mark.parametrize("case", TEXT["emailFold"], ids=ids(TEXT["emailFold"]))
def test_email_fold(case: dict[str, Any]) -> None:
    assert text.fold_email(case["input"]) == case["output"]


@pytest.mark.parametrize("case", TEXT["formDecode"], ids=ids(TEXT["formDecode"]))
def test_form_decode(case: dict[str, Any]) -> None:
    assert text.decode_form(case["body"]) == [tuple(pair) for pair in case["pairs"]]


@pytest.mark.parametrize("case", TEXT["nonNegativeInteger"], ids=ids(TEXT["nonNegativeInteger"]))
def test_non_negative_integer(case: dict[str, Any]) -> None:
    assert text.parse_non_negative_integer(case["input"]) == case["value"]


@pytest.mark.parametrize("case", BASIC["parse"], ids=ids(BASIC["parse"]))
def test_basic_auth_parse(case: dict[str, Any]) -> None:
    parsed = oauth2.try_parse_basic_auth(case["header"])
    if case["credentials"] is None:
        assert parsed is None
        with pytest.raises(oauth2.InvalidClientError):
            oauth2.parse_basic_auth(case["header"])
        return
    raised = oauth2.parse_basic_auth(case["header"])
    assert parsed is not None
    assert raised.name == parsed.name
    assert oauth2.same_secret(raised.secret, parsed.secret)
    assert parsed is not None
    assert parsed.name == case["credentials"]["name"]
    assert parsed.secret.expose() == case["credentials"]["pass"]


@pytest.mark.parametrize("case", BASIC["encode"], ids=[c["header"] for c in BASIC["encode"]])
def test_basic_auth_encode(case: dict[str, Any]) -> None:
    header = oauth2.encode_basic_auth(case["client_id"], case["client_secret"])
    assert header == case["header"]
    parsed = oauth2.parse_basic_auth(header)
    assert parsed is not None
    assert (parsed.name, parsed.secret.expose()) == (case["client_id"], case["client_secret"])


@pytest.mark.parametrize("case", GRANT["cases"], ids=ids(GRANT["cases"]))
def test_grant_type(case: dict[str, Any]) -> None:
    parsed = oauth2.GrantType.parse(case["value"])
    assert oauth2.is_grant_type(case["value"]) is case["valid"]
    if not case["valid"]:
        assert parsed is None
        return
    assert isinstance(parsed, oauth2.GrantType) is case["known"]
    assert parsed == case["value"]


@pytest.mark.parametrize("case", PKCE["challenges"], ids=ids(PKCE["challenges"]))
def test_pkce_challenge(case: dict[str, Any]) -> None:
    assert case["method"] == "S256"
    assert pkce.s256_challenge(case["verifier"]) == case["challenge"]
    assert pkce.verify_code_challenge(case["verifier"], case["challenge"])
    tampered = case["challenge"][:-1] + ("B" if case["challenge"].endswith("A") else "A")
    assert not pkce.verify_code_challenge(case["verifier"], tampered)


@pytest.mark.parametrize("case", PKCE["verifiers"], ids=ids(PKCE["verifiers"]))
def test_pkce_verifier(case: dict[str, Any]) -> None:
    assert pkce.validate_code_verifier(case["verifier"]) is case["valid"]


@pytest.mark.parametrize("case", ERRORS["cases"], ids=ids(ERRORS["cases"]))
def test_error_responses(case: dict[str, Any]) -> None:
    error = oauth2.OAuth2Error(
        case.get("message"),
        code=case["code"],
        error_uri=case.get("error_uri"),
        extensions=case.get("extensions"),
    )
    assert error.status == case["status"]
    assert case["oauth2"]["content_type"] == oauth2.OAUTH2_JSON
    assert error.to_oauth2_dict() == case["oauth2"]["body"]
    assert dict(error.headers)["content-type"] == case["problem_details"]["content_type"]
    assert error.to_dict() == case["problem_details"]["body"]

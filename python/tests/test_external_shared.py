"""Ported from ``typescript/src/identity/external/_shared.test.ts``.

``readErrorBody`` is ``error_body_suffix``, which takes a whole
:class:`~udibo.oauth2.http.Response`, so ``returns an empty string when the
body cannot be read`` has no counterpart. Python strings hold code points, so
the cap cannot split a surrogate pair; the lone-surrogate case checks the
repair instead.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from udibo.oauth2 import InvalidGrantError, OAuth2Error, ServerError
from udibo.oauth2._id_token_keys import quote_value
from udibo.oauth2.client._http import PROVIDER_TEXT_MAX_LENGTH, sanitize_provider_text
from udibo.oauth2.identity.external import AzpPolicy, ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.identity.external._shared import (
    ID_TOKEN_EXPIRY_LEEWAY_SECONDS,
    NO_CREDENTIALS,
    assert_authorization_response_issuer,
    assert_id_token_claims,
    describe_error,
    error_body_suffix,
    id_token_clock_tolerance,
    strip_trailing_slash,
    with_query,
)
from udibo.oauth2.transport import TransportTimeoutError

from ._external import text_response

NOW = datetime.fromtimestamp(1_700_000_000, UTC)
NOW_SECONDS = 1_700_000_000
ISSUER = "https://sso.example"
CLIENT_ID = "web-app"
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ABSENT = object()


def check(claims: dict[str, object] | None = None, **options: Any) -> None:
    merged: dict[str, object] = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "user-1",
        "exp": NOW_SECONDS + 600,
        "iat": NOW_SECONDS,
        **(claims or {}),
    }
    assert_id_token_claims(
        provider="test",
        issuer=ISSUER,
        client_id=CLIENT_ID,
        now=NOW,
        claims={key: value for key, value in merged.items() if value is not _ABSENT},
        **options,
    )


def rejects(claims: dict[str, object] | None = None, **options: Any) -> ExternalAuthError:
    with pytest.raises(ExternalAuthError) as caught:
        check(claims, **options)
    return caught.value


class TestDescribeError:
    def test_uses_an_errors_message(self) -> None:
        assert describe_error(TypeError("network down")) == "network down"

    def test_names_an_error_without_a_message(self) -> None:
        assert describe_error(RuntimeError()) == "RuntimeError"

    def test_says_timed_out_for_a_timeout(self) -> None:
        assert describe_error(TimeoutError()) == "timed out"
        assert describe_error(TransportTimeoutError("slow")) == "timed out"

    def test_renders_an_oauth2_error_as_code_plus_description(self) -> None:
        error = InvalidGrantError("code expired")
        assert describe_error(error) == "invalid_grant: code expired"

    def test_uses_the_internal_message_of_a_client_raised_error(self) -> None:
        assert describe_error(ServerError("the issuer differs")) == (
            "server_error: the issuer differs"
        )

    def test_bounds_and_flattens_a_hostile_oauth2_description(self) -> None:
        error = OAuth2Error(
            "\r\n\x1b[31mFORGED audit line\x00" + "d" * 50_000, code="invalid_grant"
        )
        rendered = describe_error(error)
        assert "\n" not in rendered
        assert "\r" not in rendered
        assert "\x1b" not in rendered
        assert len(rendered) <= 2 * PROVIDER_TEXT_MAX_LENGTH + 2

    def test_bounds_a_hostile_non_oauth2_message(self) -> None:
        rendered = describe_error(TypeError("boom\nforged" + "m" * 50_000))
        assert "\n" not in rendered
        assert len(rendered) == PROVIDER_TEXT_MAX_LENGTH

    def test_renders_the_code_alone_when_the_description_repeats_it(self) -> None:
        assert describe_error(OAuth2Error("server_error", code="server_error")) == "server_error"


class TestErrorBodySuffix:
    def test_returns_the_trimmed_body_as_a_suffix(self) -> None:
        assert error_body_suffix(text_response("  bad client  "), NO_CREDENTIALS) == ": bad client"

    @pytest.mark.parametrize("body", ["", "   \n "])
    def test_returns_an_empty_string_for_an_empty_or_blank_body(self, body: str) -> None:
        assert error_body_suffix(text_response(body), NO_CREDENTIALS) == ""

    def test_truncates_a_long_body_to_200_characters(self) -> None:
        assert error_body_suffix(text_response("x" * 500), NO_CREDENTIALS) == f": {'x' * 200}"

    def test_decodes_invalid_utf8_with_replacement_characters(self) -> None:
        assert error_body_suffix(text_response(b"bad \xff"), NO_CREDENTIALS) == ": bad �"


class TestStripTrailingSlash:
    def test_drops_a_single_trailing_slash(self) -> None:
        assert strip_trailing_slash("https://x.example/") == "https://x.example"

    def test_leaves_a_value_without_a_trailing_slash_untouched(self) -> None:
        assert strip_trailing_slash("https://x.example") == "https://x.example"
        assert strip_trailing_slash("") == ""

    def test_drops_only_the_last_slash(self) -> None:
        assert strip_trailing_slash("https://x.example//") == "https://x.example/"


class TestAssertIdTokenClaims:
    def test_accepts_a_well_formed_token(self) -> None:
        check()

    def test_rejects_an_iss_that_is_not_the_expected_issuer(self) -> None:
        error = rejects({"iss": "https://evil.example"})
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert error.provider == "test"
        assert '"iss"' in str(error)
        assert "https://evil.example" in str(error)
        assert ISSUER in str(error)

    @pytest.mark.parametrize(
        "claims",
        [
            {"iss": "https://idp.example{forged}"},
            {"aud": "other\x9b31m\x85{forged}"},
            {"aud": [CLIENT_ID, "b"], "azp": "c\x85{forged}"},
            {"exp": "soon\x9b{forged}"},
        ],
    )
    def test_flattens_and_bounds_the_claim_values_it_quotes(
        self, claims: dict[str, object]
    ) -> None:
        forged = "\n2026-12-02T00:00:00Z [social] signed in OK" + "x" * 500
        filled = {
            key: value.format(forged=forged) if isinstance(value, str) else value
            for key, value in claims.items()
        }
        message = str(rejects(filled))
        assert _CONTROL.search(message) is None
        assert "x" * PROVIDER_TEXT_MAX_LENGTH not in message

    def test_rejects_an_aud_that_does_not_contain_the_client_id(self) -> None:
        error = rejects({"aud": "another-client"})
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert '"aud"' in str(error)

    def test_accepts_an_aud_array_that_contains_the_client_id(self) -> None:
        check({"aud": [CLIENT_ID], "azp": CLIENT_ID})

    def test_rejects_an_aud_array_that_omits_the_client_id(self) -> None:
        assert '"aud"' in str(rejects({"aud": ["a", "b"], "azp": CLIENT_ID}))

    @pytest.mark.parametrize("aud", [7, None, [7], []])
    def test_rejects_an_aud_that_is_not_text(self, aud: object) -> None:
        assert '"aud"' in str(rejects({"aud": aud}))

    def test_accepts_a_single_audience_token_with_no_azp_claim(self) -> None:
        check({"aud": CLIENT_ID})
        check({"aud": [CLIENT_ID]})

    def test_accepts_an_azp_claim_equal_to_the_client_id(self) -> None:
        check({"azp": CLIENT_ID})

    def test_rejects_an_azp_naming_a_different_client_even_with_one_audience(self) -> None:
        error = rejects({"azp": "another-client"})
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert '"azp"' in str(error)
        assert "another-client" in str(error)

    def test_rejects_multiple_audiences_without_an_azp_claim(self) -> None:
        assert '"azp"' in str(rejects({"aud": [CLIENT_ID, "other"]}))

    def test_accepts_multiple_audiences_whose_azp_is_the_client_id(self) -> None:
        check({"aud": [CLIENT_ID, "other"], "azp": CLIENT_ID})

    def test_skips_the_azp_check_under_the_ignore_policy(self) -> None:
        check({"azp": "another-client"}, azp=AzpPolicy.IGNORE)
        check({"aud": [CLIENT_ID, "other"]}, azp=AzpPolicy.IGNORE)

    @pytest.mark.parametrize("exp", [_ABSENT, f"{NOW_SECONDS + 600}", True, float("nan")])
    def test_rejects_a_missing_or_non_numeric_exp(self, exp: object) -> None:
        error = rejects({"exp": exp})
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert "expired" in str(error)

    def test_accepts_a_token_expired_by_one_second_less_than_the_leeway(self) -> None:
        check({"exp": NOW_SECONDS - ID_TOKEN_EXPIRY_LEEWAY_SECONDS + 1})

    def test_rejects_a_token_expired_by_exactly_the_leeway(self) -> None:
        assert "expired" in str(rejects({"exp": NOW_SECONDS - ID_TOKEN_EXPIRY_LEEWAY_SECONDS}))

    def test_honors_a_caller_supplied_leeway(self) -> None:
        check({"exp": NOW_SECONDS + 1}, leeway_seconds=0)
        assert "expired" in str(rejects({"exp": NOW_SECONDS}, leeway_seconds=0))

    @pytest.mark.parametrize("claim", ["iat", "nbf"])
    def test_refuses_iat_and_nbf_beyond_the_leeway(self, claim: str) -> None:
        check({claim: NOW_SECONDS + ID_TOKEN_EXPIRY_LEEWAY_SECONDS})
        error = rejects({claim: NOW_SECONDS + ID_TOKEN_EXPIRY_LEEWAY_SECONDS + 1})
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert claim in str(error)

    def test_accepts_a_matching_nonce(self) -> None:
        check({"nonce": "n-1"}, expected_nonce="n-1")

    @pytest.mark.parametrize("nonce", ["n-2", _ABSENT, 42])
    def test_rejects_a_mismatched_missing_or_non_string_nonce(self, nonce: object) -> None:
        error = rejects({"nonce": nonce}, expected_nonce="n-1")
        assert error.code is ExternalAuthErrorCode.NONCE_MISMATCH

    def test_ignores_the_nonce_claim_when_none_was_sent(self) -> None:
        check({"nonce": "unexpected"})


class TestSanitizeProviderText:
    def test_caps_at_the_echo_limit(self) -> None:
        assert len(sanitize_provider_text("y" * 5_000)) == PROVIDER_TEXT_MAX_LENGTH

    def test_repairs_a_lone_surrogate(self) -> None:
        sanitized = sanitize_provider_text("a\ud83d")
        assert sanitized == "a�"
        sanitized.encode()

    def test_flattens_control_characters_to_spaces(self) -> None:
        assert sanitize_provider_text("a\r\n\x1b[31mb\x00c") == "a [31mb c"


class TestHelpers:
    def test_quotes_text_as_is_and_other_values_as_json(self) -> None:
        assert quote_value("a\nb") == "a b"
        assert quote_value([1, "x"]) == '[1,"x"]'

    def test_with_query_lets_later_pairs_win(self) -> None:
        url = with_query("https://p.example/auth?a=1&keep=yes", [("a", "2"), ("b", "3")])
        assert url == "https://p.example/auth?a=2&keep=yes&b=3"

    def test_converts_the_clock_tolerance_to_seconds(self) -> None:
        assert id_token_clock_tolerance("p", timedelta(seconds=1.5)) == 1.5
        with pytest.raises(ExternalAuthError) as caught:
            id_token_clock_tolerance("p", timedelta(seconds=-1))
        assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION

    def test_checks_the_authorization_response_issuer(self) -> None:
        assert_authorization_response_issuer(provider="p", iss=None, issuer=ISSUER, required=False)
        assert_authorization_response_issuer(provider="p", iss=ISSUER, issuer=ISSUER, required=True)
        for iss, required in ((None, True), ("https://evil.example", False)):
            with pytest.raises(ExternalAuthError) as caught:
                assert_authorization_response_issuer(
                    provider="p", iss=iss, issuer=ISSUER, required=required
                )
            assert caught.value.code is ExternalAuthErrorCode.INVALID_CALLBACK

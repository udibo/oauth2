from __future__ import annotations

import copy
import dataclasses
import json
import logging
import pickle
import pprint
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st
from udibo.http_error import HttpError

from udibo import oauth2
from udibo.oauth2 import errors, pkce, text
from udibo.oauth2.clock import epoch_milliseconds, epoch_seconds, is_jwt_expired, is_past
from udibo.oauth2.testing import ManualClock

# --- errors ---------------------------------------------------------------


def test_code_and_class_always_agree() -> None:
    error = oauth2.OAuth2Error("expired", code="invalid_grant")
    assert type(error) is oauth2.InvalidGrantError
    assert isinstance(error, oauth2.OAuth2Error)
    assert isinstance(error, HttpError)
    assert error.code is oauth2.ErrorCode.INVALID_GRANT
    assert oauth2.InvalidGrantError().code == "invalid_grant"
    with pytest.raises(ValueError, match="has code invalid_grant"):
        oauth2.InvalidGrantError(code="invalid_client")
    assert oauth2.InvalidGrantError(code="invalid_grant").status == 400


def test_base_class_defaults_and_unknown_codes() -> None:
    default = oauth2.OAuth2Error("boom")
    assert type(default) is oauth2.ServerError
    custom = oauth2.OAuth2Error("x", code="custom_code")
    assert type(custom) is oauth2.OAuth2Error
    assert (custom.code, custom.status, custom.title) == ("custom_code", 500, "OAuth2 Error")
    not_found = oauth2.OAuth2Error(code="not_found")
    assert (type(not_found), not_found.status) == (oauth2.OAuth2Error, 404)
    with pytest.raises(ValueError, match="empty"):
        oauth2.OAuth2Error(code="")


@pytest.mark.parametrize("name", ["error", "error_description", "error_uri"])
def test_reserved_extensions_are_refused(name: str) -> None:
    with pytest.raises(ValueError, match="reserved"):
        oauth2.InvalidRequestError("x", extensions={name: "y"})


def test_server_errors_never_expose_their_message() -> None:
    error = oauth2.ServerError("password is hunter2")
    assert "hunter2" not in json.dumps(error.to_oauth2_dict())
    assert "hunter2" not in error.to_bytes().decode()
    assert error.message == "password is hunter2"
    assert (
        error.to_oauth2_dict()["error_description"]
        == "The server encountered an unexpected condition."
    )


def test_error_uri_and_type() -> None:
    error = oauth2.InvalidGrantError("x", error_uri="https://e/1")
    assert (error.error_uri, error.type) == ("https://e/1", "https://e/1")
    typed = oauth2.InvalidGrantError("x", type="https://t/1")
    assert typed.to_oauth2_dict()["error_uri"] == "https://t/1"
    assert repr(typed) == "InvalidGrantError(code='invalid_grant', status=400)"


def test_to_oauth2_error_keeps_local_errors_and_filters_headers() -> None:
    error = oauth2.TemporarilyUnavailableError(
        "busy",
        headers={
            "Retry-After": "5",
            "Set-Cookie": "a=1",
            "Location": "/x",
            "Cache-Control": "no-store",
        },
    )
    answered = oauth2.to_oauth2_error(error)
    assert type(answered) is oauth2.TemporarilyUnavailableError
    assert dict(answered.headers) == {
        "content-type": "application/problem+json",
        "retry-after": "5",
        "cache-control": "no-store",
    }
    assert answered.message == "busy"
    assert answered.code == error.code
    clean = oauth2.InvalidGrantError("x")
    assert oauth2.to_oauth2_error(clean) is clean
    nonce = oauth2.InvalidGrantError("x", headers={"DPoP-Nonce": "n"})
    assert dict(oauth2.to_oauth2_error(nonce).headers).get("dpop-nonce") is None
    assert (
        dict(oauth2.to_oauth2_error(oauth2.UseDpopNonceError(headers={"DPoP-Nonce": "n"})).headers)[
            "dpop-nonce"
        ]
        == "n"
    )


def test_to_oauth2_error_hides_everything_else() -> None:
    plain = ValueError("db down")
    answered = oauth2.to_oauth2_error(plain)
    assert (type(answered), answered.__cause__) == (oauth2.ServerError, plain)
    assert answered.message == "unexpected error"
    http = HttpError(status=404, message="nope")
    assert oauth2.to_oauth2_error(http).code == "server_error"


def test_to_oauth2_error_never_looks_through_the_cause() -> None:
    try:
        try:
            raise oauth2.InvalidGrantError("inner")
        except oauth2.InvalidGrantError as inner:
            raise RuntimeError("outer") from inner
    except RuntimeError as outer:
        assert oauth2.to_oauth2_error(outer).code == "server_error"


def test_upstream_errors_become_server_errors() -> None:
    upstream = errors._mark_upstream(oauth2.InvalidGrantError("their text"))  # pyright: ignore[reportPrivateUsage]
    assert isinstance(upstream, oauth2.OAuth2Error)
    assert upstream.is_upstream
    assert oauth2.is_upstream_error(upstream)
    assert not oauth2.is_local_oauth2_error(upstream)
    answered = oauth2.to_oauth2_error(upstream)
    assert (answered.code, answered.message) == ("server_error", "upstream error")
    assert "their text" not in answered.to_bytes().decode()
    restored = pickle.loads(pickle.dumps(upstream))
    assert restored.is_upstream
    marked_plain = errors._mark_upstream(OSError("refused"))  # pyright: ignore[reportPrivateUsage]
    assert oauth2.to_oauth2_error(marked_plain).message == "upstream error"


def test_errors_pickle() -> None:
    error = oauth2.InsufficientScopeError("needs write", extensions={"requiredScope": "write"})
    restored = pickle.loads(pickle.dumps(error))
    assert type(restored) is oauth2.InsufficientScopeError
    assert restored.to_dict() == error.to_dict()
    assert restored.code == error.code


def test_pkce_helpers() -> None:
    verifier = pkce.generate_code_verifier()
    assert pkce.validate_code_verifier(verifier)
    assert pkce.validate_code_challenge(pkce.s256_challenge(verifier))
    assert pkce.validate_code_challenge("anything", "custom")
    assert not pkce.validate_code_challenge("short", "plain")
    assert not pkce.verify_code_challenge(verifier, pkce.s256_challenge(verifier), "plain")
    assert not pkce.verify_code_challenge("short", pkce.s256_challenge("short"))
    assert pkce.get_challenge_method(pkce.CHALLENGE_METHODS) is pkce.s256_challenge


def test_absent_sentinel() -> None:
    assert repr(oauth2.ABSENT) == "ABSENT"
    assert not oauth2.ABSENT


def test_error_code_parse() -> None:
    assert oauth2.ErrorCode.parse("invalid_grant") is oauth2.ErrorCode.INVALID_GRANT
    assert oauth2.ErrorCode.parse("Invalid_Grant") == "Invalid_Grant"
    assert not isinstance(oauth2.ErrorCode.parse("x"), oauth2.ErrorCode)


# --- secrets (rule 14) ------------------------------------------------------


@dataclasses.dataclass(frozen=True, slots=True)
class Record:
    token: oauth2.Secret


def test_secret_prints_as_a_placeholder_everywhere() -> None:
    secret = oauth2.Secret("hunter2")
    record = Record(secret)
    outputs = [
        repr(secret),
        str(secret),
        f"{secret}",
        f"{secret!r:>30}",
        "%s %r" % (secret, secret),  # noqa: UP031
        "{}".format(secret),  # noqa: UP032
        repr(record),
        str(dataclasses.asdict(record)),
        pprint.pformat({"a": [secret]}),
        str(vars(Record)),
    ]
    for output in outputs:
        assert "hunter2" not in output, output
    assert "[REDACTED]" in str(secret)


def test_secret_never_reaches_a_log_record(caplog: pytest.LogCaptureFixture) -> None:
    logger = logging.getLogger("udibo.oauth2.test")
    with caplog.at_level(logging.INFO):
        logger.info("token %s in %r", oauth2.Secret("hunter2"), Record(oauth2.Secret("hunter2")))
        logger.info({"token": oauth2.Secret("hunter2")})
    assert "hunter2" not in caplog.text


def test_secret_refuses_serializers_and_drivers() -> None:
    secret = oauth2.Secret("hunter2")
    with pytest.raises(TypeError):
        json.dumps({"token": secret})
    with pytest.raises(TypeError):
        pickle.dumps(secret)
    with pytest.raises(TypeError):
        pickle.dumps(Record(secret))
    connection = sqlite3.connect(":memory:")
    connection.execute("create table t (v)")
    with pytest.raises(sqlite3.ProgrammingError):
        connection.execute("insert into t values (?)", (secret,))
    connection.close()
    assert copy.deepcopy(secret) is secret
    assert copy.copy(secret) is secret


def test_secret_has_no_attribute_that_holds_the_value() -> None:
    secret = oauth2.Secret("hunter2")
    assert not hasattr(secret, "__dict__")
    for name in dir(secret):
        value = getattr(secret, name, None)
        assert value != "hunter2", name
    with pytest.raises(AttributeError):
        secret.expose = lambda: "x"
    with pytest.raises(AttributeError):
        del secret.expose
    with pytest.raises(TypeError):

        class Leaky(oauth2.Secret):  # type: ignore[misc]
            pass


def test_secret_construction_and_comparison() -> None:
    with pytest.raises(TypeError, match="REDACTED"):
        oauth2.Secret("[REDACTED]")
    with pytest.raises(TypeError, match="str"):
        oauth2.Secret(b"bytes")  # type: ignore[arg-type]
    secret = oauth2.Secret("abc")
    assert secret.equals("abc")
    assert secret.equals(oauth2.Secret("abc"))
    assert not secret.equals("abd")
    assert not secret.equals("ab")
    with pytest.raises(TypeError):
        _ = secret != oauth2.Secret("abc")  # == and != are refused
    assert oauth2.Secret.of(secret) is secret
    assert oauth2.Secret.of("x").expose() == "x"
    empty = oauth2.Secret("")
    assert empty.is_empty
    assert not empty
    assert secret
    assert oauth2.same_secret(None, None)
    assert not oauth2.same_secret(secret, None)
    assert oauth2.same_secret(secret, oauth2.Secret("abc"))
    assert oauth2.is_secret_placeholder("[REDACTED]")


def test_basic_auth_refuses_the_placeholder_secret() -> None:
    header = oauth2.encode_basic_auth("client", "[REDACTED]")
    assert oauth2.try_parse_basic_auth(header) is None
    assert oauth2.try_parse_basic_auth(None) is None
    for value, message in [
        (None, "authorization header required"),
        ("", "authorization header required"),
        ("Bearer x", "unsupported authorization header"),
        ("Basic a", "authorization header is not correctly encoded"),
        ("Basic YWJj", "authorization header is malformed"),
        (header, "authorization header is malformed"),
    ]:
        with pytest.raises(oauth2.InvalidClientError) as raised:
            oauth2.parse_basic_auth(value)
        assert raised.value.message == message
    parsed = oauth2.parse_basic_auth(oauth2.encode_basic_auth("client", "s"))
    assert parsed is not None
    assert "s'" not in repr(parsed)


# --- scope -----------------------------------------------------------------


def test_scope_behaves_as_an_ordered_immutable_set() -> None:
    a = oauth2.Scope("read write")
    b = oauth2.Scope("write admin")
    assert str(a | b) == "read write admin"
    assert str(a & b) == "write"
    assert str(a - b) == "read"
    assert str(a.union(["x"])) == "read write x"
    assert str(a.intersection(["write"])) == "write"
    assert str(a.difference(["write"])) == "read"
    assert a == oauth2.Scope("write read")
    assert hash(a) == hash(oauth2.Scope("write read"))
    assert {a: 1}[oauth2.Scope("write read")] == 1
    assert a.issuperset(["read"])
    assert oauth2.Scope("read").issubset(a)
    assert a >= oauth2.Scope("read")
    assert not oauth2.Scope("read") >= a
    assert oauth2.Scope() == oauth2.Scope("")
    assert not oauth2.Scope()
    assert repr(a) == "Scope('read write')"
    assert pickle.loads(pickle.dumps(a)) == a
    assert a != "read write"
    with pytest.raises(AttributeError):
        a._text = "x"  # pyright: ignore[reportPrivateUsage]
    with pytest.raises(oauth2.ScopeSyntaxError):
        oauth2.Scope.from_tokens(["two words"])
    with pytest.raises(oauth2.ScopeSyntaxError):
        _ = a | {"bad token"}
    with pytest.raises(oauth2.ScopeSyntaxError):
        oauth2.Scope(None)  # type: ignore[arg-type]


nqchar = st.text(
    alphabet=st.characters(
        codec="ascii", min_codepoint=0x21, max_codepoint=0x7E, exclude_characters='"\\'
    ),
    min_size=1,
    max_size=8,
)


@given(st.lists(nqchar, max_size=8))
def test_scope_round_trips(tokens: list[str]) -> None:
    scope = oauth2.Scope.from_tokens(tokens)
    assert list(scope) == list(dict.fromkeys(tokens))
    assert oauth2.Scope(str(scope)) == scope


@given(st.text(max_size=40))
def test_scope_parse_agrees_with_the_regex(value: str) -> None:
    try:
        scope = oauth2.Scope(value)
    except oauth2.ScopeSyntaxError:
        return
    assert str(scope) == " ".join(dict.fromkeys(value.split(" "))) if value else str(scope) == ""


# --- text ------------------------------------------------------------------


def test_text_whitespace_is_not_pythons() -> None:
    assert text.trim_text("\x85a\x85") == "\x85a\x85"
    assert text.trim_text(" \u3000 ") == ""


def test_long_integers_are_refused_without_parsing() -> None:
    assert text.parse_non_negative_integer("1" * 5000) is None
    assert text.parse_non_negative_integer("0" * 5000 + "1") == 1


def test_forgiving_base64() -> None:
    assert text.forgiving_base64_decode("aGk") == b"hi"
    assert text.forgiving_base64_decode("aG k=") == b"hi"
    assert text.forgiving_base64_decode("a===") is None
    assert text.forgiving_base64_decode("a") is None
    assert text.forgiving_base64_decode("a-b_") is None


def test_form_url_encoding_round_trips() -> None:
    assert text.form_url_encode("a b!~*") == "a+b%21%7E*"
    assert text.form_url_decode_strict("a+b%21%7E*") == "a b!~*"
    assert text.form_url_decode_strict("%zz+") == "%zz+"
    assert text.form_url_decode_strict("%C3") == "%C3"
    assert text.form_url_decode_strict("%4") == "%4"


# --- clock -----------------------------------------------------------------


def test_clocks() -> None:
    clock = ManualClock()
    assert isinstance(clock, oauth2.Clock)
    start = clock.now()
    clock.advance(timedelta(seconds=5))
    assert clock.now() - start == timedelta(seconds=5)
    clock.set(datetime(2030, 1, 1, tzinfo=UTC))
    assert clock.now().year == 2030
    assert repr(clock) == "ManualClock(2030-01-01T00:00:00+00:00)"
    with pytest.raises(ValueError, match="timezone-aware"):
        ManualClock(datetime(2030, 1, 1))
    with pytest.raises(ValueError, match="timezone-aware"):
        clock.set(datetime(2030, 1, 1))
    assert oauth2.SYSTEM_CLOCK.now().tzinfo is not None
    assert repr(oauth2.SYSTEM_CLOCK) == "SystemClock()"


def test_epoch_and_expiry_edges() -> None:
    moment = datetime(1970, 1, 1, 0, 0, 1, 999_999, tzinfo=UTC)
    assert epoch_milliseconds(moment) == 1999
    assert epoch_seconds(moment) == 1
    before = datetime(1969, 12, 31, 23, 59, 59, 500_000, tzinfo=UTC)
    assert epoch_milliseconds(before) == -500
    with pytest.raises(ValueError, match="timezone-aware"):
        epoch_milliseconds(datetime(2030, 1, 1))
    now = datetime(2030, 1, 1, tzinfo=UTC)
    assert is_jwt_expired(True, now)
    assert is_jwt_expired(float("inf"), now)
    assert is_jwt_expired(float("nan"), now)
    assert is_jwt_expired(10**400, now, skew_seconds=1.5)
    assert not is_jwt_expired(10**12, now)
    assert is_past(datetime(2030, 1, 1), now)
    assert is_past(0, now, skew_seconds=float("inf"))


def test_pkce_never_raises_on_odd_input() -> None:
    verifier = pkce.generate_code_verifier()
    assert pkce.verify_code_challenge(verifier, "\ud800") is False
    assert pkce.verify_code_challenge(verifier, pkce.s256_challenge(verifier)) is True
    assert pkce.CODE_VERIFIER_PATTERN.fullmatch(verifier)
    state = pkce.generate_state()
    assert len(state) == 36
    assert state != pkce.generate_state()


def test_lone_surrogates_never_raise_in_comparisons() -> None:
    assert text.utf8_encode("a\ud800") == b"a\xef\xbf\xbd"
    assert pkce.s256_challenge("\ud800") == pkce.s256_challenge("\ufffd")
    assert oauth2.Secret("\ud800").equals("\ud800") is True
    assert oauth2.Secret("\ud800").equals("\ufffd") is False


def test_pkce_empty_method_is_a_method_name_not_the_default() -> None:
    verifier = pkce.generate_code_verifier()
    challenge = pkce.s256_challenge(verifier)
    assert pkce.verify_code_challenge(verifier, challenge, "") is False
    assert pkce.get_challenge_method(pkce.CHALLENGE_METHODS, "") is None
    assert pkce.validate_code_challenge("x", "") is True
    assert pkce.validate_code_challenge("x") is False


def test_numbers_too_large_for_a_float_have_expired() -> None:
    now = ManualClock().now()
    assert is_jwt_expired(10**400, now) is True
    assert is_jwt_expired(1, now, skew_seconds=10**400) is True
    assert is_past(10**400, now) is True
    assert is_past(0, now, skew_seconds=10**400) is True


def test_form_decoding_gives_one_replacement_per_lone_surrogate() -> None:
    assert text.decode_form("a=\ud800") == [("a", "\ufffd")]


def test_secret_refuses_equality_and_placeholder_never_matches() -> None:
    secret = oauth2.Secret("x")
    with pytest.raises(TypeError, match="equals"):
        _ = secret == oauth2.Secret("x")
    assert secret.equals("[REDACTED]") is False
    assert oauth2.Secret("").equals("[REDACTED]") is False
    assert hash(secret) == hash(secret)


def test_scope_operators_and_equality() -> None:
    a = oauth2.Scope("read write")
    union: oauth2.Scope = a | {"admin"}
    common: oauth2.Scope = a & {"read"}
    rest: oauth2.Scope = a - {"read"}
    either: oauth2.Scope = a ^ oauth2.Scope("write admin")
    assert (str(union), str(common), str(rest), str(either)) == (
        "read write admin",
        "read",
        "write",
        "read admin",
    )
    assert str(a ^ ["admin"]) == "read write admin"
    assert a == {"write", "read"}
    assert a == frozenset({"read", "write"})
    assert hash(a) == hash(frozenset({"read", "write"}))
    assert a != ["read", "write"]
    with pytest.raises(TypeError):
        oauth2.Scope.from_tokens("read")


@pytest.mark.parametrize(
    "error",
    [
        oauth2.ServerError("pool exhausted", expose=True),
        oauth2.OAuth2Error("pool exhausted", code="temporarily_unavailable", expose=True),
        oauth2.OAuth2Error("pool exhausted", code="invalid_request", status=502, expose=True),
    ],
)
def test_a_server_error_never_sends_its_message(error: oauth2.OAuth2Error) -> None:
    default = oauth2.OAuth2Error(status=error.status).detail
    assert not error.expose
    assert error.message == "pool exhausted"
    assert error.to_oauth2_dict()["error_description"] == default
    assert error.to_dict()["detail"] == default


def test_a_server_error_sends_a_detail_written_for_the_client() -> None:
    error = oauth2.ServerError("pool exhausted", detail="Try again later.")
    assert error.to_oauth2_dict()["error_description"] == "Try again later."

"""Property tests over every parser of untrusted input, mirroring ``rust/fuzz/fuzz_targets``.

Each parser may answer or refuse with its documented error, never raise
anything else, and the invariants the Rust targets assert hold here too.
CI runs the ``ci`` profile from ``conftest.py``; the nightly job sets
``HYPOTHESIS_PROFILE=nightly`` for many more examples per target.
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import timedelta

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from udibo.oauth2.basic_auth import encode_basic_auth, parse_basic_auth, try_parse_basic_auth
from udibo.oauth2.errors import (
    InvalidClientError,
    InvalidDpopProofError,
    InvalidRequestError,
    InvalidScopeError,
    UseDpopNonceError,
)
from udibo.oauth2.identity.migration import parse_phc
from udibo.oauth2.identity.passkeys._webauthn import Invalid, parse_authenticator_data
from udibo.oauth2.scope import Scope, ScopeSyntaxError
from udibo.oauth2.server import (
    DpopOptions,
    DpopProofTarget,
    MemoryDpopReplayStore,
    check_redirect_uri_pattern,
    generate_signing_key,
    match_redirect_uri,
    parse_scope,
    verify_dpop_proof,
    verify_jwt,
)
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.authentication_request import parse_authentication_request
from udibo.oauth2.url import safe_return_to

_KEY = generate_signing_key("ES256")
_REGISTERED = ("https://*.app.example.com/callback", "http://127.0.0.1/callback")

# Text near the shapes the parsers expect finds more than uniform text does.
_URLISH = st.one_of(
    st.text(),
    st.builds(
        "".join,
        st.lists(
            st.sampled_from(
                [
                    "https://",
                    "http://",
                    "//",
                    "/",
                    "\\",
                    "@",
                    ":",
                    "?",
                    "#",
                    "%2F",
                    "%",
                    ".",
                    "*",
                    "app",
                    ".example.com",
                    "127.0.0.1",
                    "[::1]",
                    "callback",
                    "\t",
                    "\x00",
                    "xn--",
                    "evil.com",
                    "..",
                    "a.app.example.com",
                ]
            ),
            max_size=12,
        ),
    ),
)
_JWTISH = st.one_of(
    st.text(),
    st.builds(
        ".".join,
        st.lists(
            st.text(
                alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/",
                max_size=60,
            ),
            min_size=1,
            max_size=4,
        ),
    ),
)


@given(st.text())
def test_basic_auth(header: str) -> None:
    try:
        parsed = parse_basic_auth(header)
    except InvalidClientError:
        assert try_parse_basic_auth(header) is None
        return
    assert try_parse_basic_auth(header) is not None
    secret = parsed.secret.expose()
    again = parse_basic_auth(encode_basic_auth(parsed.name, secret))
    assert (again.name, again.secret.expose()) == (parsed.name, secret)


@given(st.text())
def test_form_and_its_parameters(body: str) -> None:
    form = Form.decode(body)
    with contextlib.suppress(InvalidRequestError):
        parse_authentication_request(form, ("none", "login", "consent", "select_account"))
    with contextlib.suppress(InvalidScopeError):
        parse_scope(form.get("scope"))
    for name, _ in form:
        assert (form.get(name) is not None) == form.has(name)


@given(_JWTISH)
def test_jwt(jwt: str) -> None:
    for ignore_expiration in (True, False):
        assert verify_jwt(jwt, _KEY.public_jwk, ignore_expiration=ignore_expiration) is None


@given(st.text())
def test_phc(phc: str) -> None:
    parse_phc(phc)


@given(st.binary(max_size=512))
def test_passkey_authenticator_data(data: bytes) -> None:
    with contextlib.suppress(Invalid):
        parse_authenticator_data(data)


@given(_URLISH)
def test_redirect_uri_and_return_to(candidate: str) -> None:
    check_redirect_uri_pattern(candidate)
    entry = match_redirect_uri(_REGISTERED, candidate, lambda _host: False)
    if entry is not None:
        assert candidate.endswith("/callback")
        if entry == _REGISTERED[0]:
            assert candidate.startswith("https://")
        else:
            assert candidate.startswith("http://127.0.0.1")
    target = safe_return_to(candidate, "/")
    assert target.startswith("/")
    assert not target.startswith(("//", "/\\"))


@given(st.text())
def test_scope(text: str) -> None:
    try:
        scope = Scope(text)
    except ScopeSyntaxError:
        return
    assert Scope(str(scope)) == scope
    assert scope.intersection(scope) == scope


@settings(suppress_health_check=[HealthCheck.too_slow])
@given(_JWTISH)
def test_dpop_proof(proof: str) -> None:
    # As the Rust target skips bytes that are no header value: a request
    # cannot carry a control character or a character outside Latin-1.
    assume(all(char == "\t" or (" " <= char <= "\xff" and char != "\x7f") for char in proof))
    options = DpopOptions(replay_store=MemoryDpopReplayStore(), max_age=timedelta(seconds=60))
    target = DpopProofTarget(
        method="GET", url="https://api.example.com/resource", access_token="token"
    )

    async def verify() -> None:
        with contextlib.suppress(InvalidDpopProofError, UseDpopNonceError):
            await verify_dpop_proof((("dpop", proof),), target, options)

    asyncio.run(verify())

"""Models keep secrets out of every default output path and refuse unsafe field values."""

from __future__ import annotations

import copy
import dataclasses
import json
import pickle
from datetime import UTC, datetime
from typing import Any

import pytest

from udibo.oauth2 import (
    AuthorizationCode,
    Client,
    ClientCredentials,
    DeviceAuthorization,
    GrantType,
    RefreshToken,
    Secret,
    Token,
    User,
)

RAW = "s3cr3t-value-that-must-not-leak"
LATER = datetime(2030, 1, 1, tzinfo=UTC)
CLIENT = Client(id="c1")
USER = User(id="u1", username="user1")


def _models() -> list[Any]:
    return [
        ClientCredentials(client_id="c1", client_secret=Secret(RAW)),
        Token(access_token=Secret(RAW), client=CLIENT, user=USER),
        RefreshToken(access_token=Secret(RAW), refresh_token=Secret(RAW), client=CLIENT, user=USER),
        AuthorizationCode(code=Secret(RAW), expires_at=LATER, client=CLIENT, user=USER),
        DeviceAuthorization(
            device_code=Secret(RAW),
            user_code=Secret(RAW),
            expires_at=LATER,
            client=CLIENT,
            interval=5,
        ),
    ]


@pytest.mark.parametrize("model", _models(), ids=lambda m: type(m).__name__)
def test_default_printing_hides_the_secret(model: Any) -> None:
    assert RAW not in repr(model)
    assert RAW not in str(model)
    assert RAW not in f"{model}"


@pytest.mark.parametrize("model", _models(), ids=lambda m: type(m).__name__)
def test_reflection_and_encoders_never_reveal_the_secret(model: Any) -> None:
    with pytest.raises(TypeError):
        pickle.dumps(model)
    try:
        flattened = dataclasses.asdict(model)
    except TypeError:
        flattened = None
    if flattened is not None:
        assert RAW not in repr(flattened)
    with pytest.raises(TypeError):
        json.dumps(model)
    try:
        copied = copy.deepcopy(model)
    except TypeError:
        copied = None
    if copied is not None:
        assert RAW not in repr(copied)


@pytest.mark.parametrize("model", _models(), ids=lambda m: type(m).__name__)
def test_models_holding_a_secret_compare_by_identity(model: Any) -> None:
    twin = dataclasses.replace(model)
    assert model == model
    assert model != twin
    assert model in [model]
    assert hash(model) == hash(model)


@pytest.mark.parametrize("field", ["grants", "redirect_uris", "post_logout_redirect_uris"])
def test_client_refuses_a_bare_string_for_a_list_field(field: str) -> None:
    make: Any = Client
    with pytest.raises(TypeError, match="tuple of strings"):
        make(id="c1", **{field: "https://app.example/logout"})
    with pytest.raises(TypeError, match="tuple of strings"):
        make(id="c1", **{field: b"x"})
    with pytest.raises(TypeError, match="tuple of strings"):
        make(id="c1", **{field: None})
    with pytest.raises(TypeError, match="only strings"):
        make(id="c1", **{field: ("ok", 1)})


def test_client_stores_list_fields_as_tuples_so_it_compares_and_hashes() -> None:
    make: Any = Client
    from_list = make(
        id="c1", grants=[GrantType.AUTHORIZATION_CODE], redirect_uris=["https://app.example/cb"]
    )
    from_tuple = Client(
        id="c1", grants=(GrantType.AUTHORIZATION_CODE,), redirect_uris=("https://app.example/cb",)
    )
    assert from_list == from_tuple
    assert hash(from_list) == hash(from_tuple)
    assert from_list.redirect_uris == ("https://app.example/cb",)
    assert "https://app.example" not in from_list.redirect_uris

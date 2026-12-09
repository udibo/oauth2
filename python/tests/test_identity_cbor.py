"""The WebAuthn CBOR decoder, ported from the Rust decoder's tests."""

from __future__ import annotations

import contextlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from udibo.oauth2.identity._cbor import (
    MAX_DEPTH,
    UNDEFINED,
    CborError,
    CborFloat,
    CborValue,
    Encoding,
    decode,
    decode_first,
    encode,
)


def lenient(text: str) -> CborValue:
    return decode(bytes.fromhex(text), Encoding.LENIENT)


def minimal(text: str) -> CborValue:
    return decode(bytes.fromhex(text), Encoding.MINIMAL)


@pytest.mark.parametrize(
    ("text", "value"),
    [
        ("00", 0),
        ("17", 23),
        ("1818", 24),
        ("1903e8", 1000),
        ("1a000f4240", 1_000_000),
        ("1b000000e8d4a51000", 1_000_000_000_000),
        ("20", -1),
        ("3863", -100),
        ("40", b""),
        ("4401020304", b"\x01\x02\x03\x04"),
        ("6449455446", "IETF"),
        ("f4", False),
        ("f5", True),
        ("f6", None),
        ("f7", UNDEFINED),
        ("83010203", [1, 2, 3]),
        ("a201020304", {1: 2, 3: 4}),
        ("a26161016162820203", {"a": 1, "b": [2, 3]}),
    ],
)
def test_reads_the_rfc_8949_appendix_a_examples_it_accepts(text: str, value: object) -> None:
    assert minimal(text) == value
    assert type(minimal(text)) is type(value)


def test_lenient_reads_long_heads_floats_and_non_ascii_text() -> None:
    assert lenient("1bffffffffffffffff") == 2**64 - 1
    assert lenient("3bffffffffffffffff") == -(2**64)
    assert lenient("62c3bc") == "ü"
    assert lenient("f93c00") == CborFloat(0x3C00)
    assert lenient("fb3ff199999999999a") == CborFloat(0x3FF1_9999_9999_999A)


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("5f42010243030405ff", "indefinite byte string"),
        ("9fff", "indefinite array"),
        ("bf61610161629f0203ffff", "indefinite map"),
        ("c11a514b67b0", "tag"),
        ("d84043010203", "tag 64"),
        ("a201020103", "duplicate key"),
        ("a2616101616102", "duplicate text key"),
        ("a1f401", "boolean key"),
        ("a1410101", "bytes key"),
        ("62c328", "invalid UTF-8"),
        ("ff", "lone break"),
        ("f0", "unassigned simple value"),
        ("f820", "two-byte simple value"),
        ("1c", "reserved additional information"),
        ("18", "truncated head"),
        ("4401", "truncated bytes"),
        ("810102", "trailing bytes"),
        ("8201", "truncated array"),
    ],
)
def test_refuses_what_it_never_accepts(text: str, why: str) -> None:
    with pytest.raises(CborError):
        lenient(text)
    with pytest.raises(CborError):
        minimal(text)
    assert why


@pytest.mark.parametrize(
    "text",
    [
        "1817",
        "190017",
        "1a000000ff",
        "1b00000000ffffffff",
        "3817",
        "5801ff",
        "780161",
        "980101",
        "b8010102",
        "f93c00",
        "fa47c35000",
        "fb3ff199999999999a",
    ],
)
def test_minimal_encoding_refuses_long_heads_and_floats_that_lenient_reads(text: str) -> None:
    lenient(text)
    with pytest.raises(CborError):
        minimal(text)


def test_minimal_encoding_refuses_what_simplewebauthns_cbor_cannot_round_trip() -> None:
    assert minimal("1b001fffffffffffff") == (1 << 53) - 1
    for text in ("1b0020000000000000", "3b0020000000000000", "62c3a9", "a16162c3a9"):
        with pytest.raises(CborError):
            minimal(text)
    lenient("1b0020000000000000")
    lenient("62c3a9")


def test_bounds_depth_and_element_counts() -> None:
    lenient("81" * MAX_DEPTH + "00")
    with pytest.raises(CborError, match="nested too deeply"):
        lenient("81" * (MAX_DEPTH + 1) + "00")
    lenient("9840" + "00" * 64)
    for text in (
        "9841" + "00" * 65,
        "9bffffffffffffffff",
        "bbffffffffffffffff",
        "5bffffffffffffffff",
        "7bffffffffffffffff",
    ):
        with pytest.raises(CborError):
            lenient(text)


def test_answers_the_bytes_after_the_first_item() -> None:
    item, rest = decode_first(bytes.fromhex("a10102ff00"), Encoding.MINIMAL)
    assert item == {1: 2}
    assert rest == b"\xff\x00"


def test_encode_round_trips_with_minimal_heads() -> None:
    value = {1: 2, 3: -7, -1: b"\x00" * 300, "fmt": "none", "list": [True, False, None]}
    assert decode(encode(value), Encoding.MINIMAL) == value
    assert encode(70000) == bytes.fromhex("1a00011170")
    assert encode(2**40) == bytes.fromhex("1b0000010000000000")
    with pytest.raises(TypeError, match="float"):
        encode(1.5)
    with pytest.raises(ValueError, match="too large"):
        encode(2**64)


@given(st.binary(max_size=200))
def test_never_raises_anything_but_cbor_error(data: bytes) -> None:
    for encoding in Encoding:
        with contextlib.suppress(CborError):
            decode_first(data, encoding)

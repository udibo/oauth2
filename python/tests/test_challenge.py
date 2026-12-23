import pytest

from udibo.oauth2._challenge import reports_challenge_error


@pytest.mark.parametrize(
    ("header", "scheme", "expected"),
    [
        ('Bearer error="invalid_token"', "Bearer", True),
        ("Bearer error=invalid_token", "Bearer", True),
        ('bearer realm="api", error="invalid_token"', "Bearer", True),
        ('Basic realm="api", Bearer realm="api", error=invalid_token', "Bearer", True),
        ('Basic error="invalid_token", Bearer realm="api"', "Bearer", False),
        ('Bearer error="invalid_request", error_description="not invalid_token"', "Bearer", False),
        ('Bearer error_description="error=invalid_token"', "Bearer", False),
        ('DPoP error="invalid_token"', "Bearer", False),
        ('DPoP error="invalid_token"', "DPoP", True),
        ('Bearer error="invalid_token', "Bearer", False),
        ('Bearer realm="a\\"b", error="invalid_token"', "Bearer", True),
        ("Bearer, Basic error=invalid_token", "Bearer", False),
        ("", "Bearer", False),
    ],
)
def test_reads_error_only_from_the_named_schemes_challenge(
    header: str, scheme: str, expected: bool
) -> None:
    assert reports_challenge_error([header], scheme, "invalid_token") is expected


def test_any_header_value_may_carry_the_challenge() -> None:
    values = ['Basic realm="api"', 'Bearer error="invalid_token"']
    assert reports_challenge_error(values, "Bearer", "invalid_token")

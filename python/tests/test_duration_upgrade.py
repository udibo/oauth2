"""Duration migration diagnostics and rewrite coverage."""

from datetime import timedelta
from pathlib import Path
from runpy import run_path
from typing import Any

import pytest

from udibo.oauth2.server import default_token_policy
from udibo.oauth2.transport import HttpLimits


def test_rewrite_only_imported_literals() -> None:
    source = """from udibo.oauth2.transport import HttpLimits as Limits
limits = Limits(5, 65536)
custom = Limits(timeout=7, max_response_bytes=4096)
other = client.send(timeout=5)
from udibo.oauth2.server import default_token_policy
policy = default_token_policy(refresh_token_lifetime=5.0000001)
"""
    migrate = run_path(str(Path(__file__).parents[1] / "codemods" / "durations.py"))["migrate"]
    result = migrate(source)
    assert "Limits(_oauth_duration(seconds=5), 65536)" in result
    assert "Limits(timeout=_oauth_duration(seconds=7), max_response_bytes=4096)" in result
    assert "client.send(timeout=5)" in result
    assert "refresh_token_lifetime=5.0000001" in result
    assert migrate(result) == result
    for shadow in ("def f(Limits): return Limits(5, 65536)", "from elsewhere import Limits"):
        mixed = source + shadow
        assert migrate(mixed) == mixed


def test_old_numbers_fail_with_an_example() -> None:
    old: Any = 5
    with pytest.raises(TypeError, match="timedelta"):
        HttpLimits(timeout=old)
    with pytest.raises(TypeError, match="timedelta"):
        default_token_policy(access_token_lifetime=old)
    with pytest.raises(ValueError, match="whole seconds"):
        default_token_policy(access_token_lifetime=timedelta(milliseconds=1))

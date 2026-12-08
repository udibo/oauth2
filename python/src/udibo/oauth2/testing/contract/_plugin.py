"""The pytest plugin that registers the ``contract`` marker the suites use."""

from __future__ import annotations

import pytest


def pytest_configure(config: pytest.Config) -> None:
    """Register ``contract(id)``, so ``--strict-markers`` accepts the suites."""
    config.addinivalue_line(
        "markers", "contract(id): a shared store contract case from conformance/contracts"
    )

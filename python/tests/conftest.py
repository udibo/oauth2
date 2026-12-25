"""Repository test configuration: the shared contract coverage gate.

``pytest --contract-coverage`` fails the session unless every case in
``conformance/contracts/*.yaml`` either passed here (a test marked
``contract(<id>)`` that ran and passed, never one that skipped) or is listed
in ``conformance/contracts/untested/python.yaml``. A listed case that passes,
an unknown id, or a ledger entry no suite lists also fails, so the ledger can
only shrink. The static tag check is ``node typescript/scripts/contract-coverage.ts
--language python``; this gate goes further and counts only passing tests.
"""

from __future__ import annotations

import os
import types
from collections.abc import Generator

import pytest
from hypothesis import HealthCheck, settings

from tests._contract_coverage import (
    coverage_problems,
    inapplicable_entries,
    ledger_ids,
    listed_contract_ids,
)
from tests._identity_timing import VirtualTime
from udibo.oauth2.identity import service as service_module

# Property tests: a short run in CI, many more examples in the nightly fuzz job.
settings.register_profile("ci", max_examples=300, deadline=None)
settings.register_profile(
    "nightly", max_examples=20_000, deadline=None, suppress_health_check=[HealthCheck.too_slow]
)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))

_PASSED = pytest.StashKey[set[str]]()
_SEEN = pytest.StashKey[set[str]]()


@pytest.fixture
def virtual(monkeypatch: pytest.MonkeyPatch) -> VirtualTime:
    clock = VirtualTime()
    monkeypatch.setattr(service_module, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    return clock


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--contract-coverage",
        action="store_true",
        help="fail unless every shared contract case passes or is in the Python ledger",
    )


def pytest_configure(config: pytest.Config) -> None:
    config.stash[_PASSED] = set()
    config.stash[_SEEN] = set()


def _contract_ids(item: pytest.Item) -> list[str]:
    return [str(mark.args[0]) for mark in item.iter_markers("contract")]


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    for item in items:
        config.stash[_SEEN].update(_contract_ids(item))


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    report = yield
    if report.when == "call" and report.passed:
        item.config.stash[_PASSED].update(_contract_ids(item))
    return report


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    config = session.config
    if not config.getoption("--contract-coverage"):
        return
    problems = coverage_problems(
        listed_contract_ids(),
        ledger_ids(),
        config.stash[_PASSED],
        config.stash[_SEEN],
        inapplicable_entries(),
    )
    reporter = config.pluginmanager.get_plugin("terminalreporter")
    for problem in problems:
        if reporter is not None:
            reporter.write_line(f"contract-coverage: {problem}", red=True)
    if problems:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
    elif reporter is not None:
        reporter.write_line(
            "contract-coverage: every listed contract case passes or is in the Python ledger."
        )

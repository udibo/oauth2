"""The contract coverage gate refuses every gap it is meant to catch."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests._contract_coverage import (
    coverage_problems,
    grown_ledger,
    inapplicable_entries,
    ledger_ids,
    listed_contract_ids,
    main,
)

LISTED = ["s/a", "s/b", "s/c"]


def test_accepts_passing_and_ledgered_cases() -> None:
    assert coverage_problems(LISTED, ["s/c"], {"s/a", "s/b"}, {"s/a", "s/b", "s/c"}) == []


def test_refuses_a_case_with_no_passing_test() -> None:
    # A skipped or failed test is seen but never passed.
    assert coverage_problems(LISTED, ["s/c"], {"s/a"}, {"s/a", "s/b"}) == [
        "s/b has no passing Python test"
    ]


def test_refuses_an_unknown_marker() -> None:
    assert coverage_problems(LISTED, ["s/c"], {"s/a", "s/b", "s/x"}, {"s/a", "s/b", "s/x"}) == [
        "a test is marked contract(s/x), which no contract suite lists"
    ]


def test_refuses_a_ledger_entry_that_passes() -> None:
    assert coverage_problems(LISTED, ["s/c"], set(LISTED), set(LISTED)) == [
        "s/c passes, so remove it from untested/python.yaml"
    ]


def test_refuses_a_stale_ledger_entry() -> None:
    assert coverage_problems(LISTED, ["s/c", "s/gone"], {"s/a", "s/b"}, {"s/a", "s/b"}) == [
        "untested/python.yaml lists s/gone, which no contract suite lists"
    ]


def test_refuses_duplicates() -> None:
    problems = coverage_problems([*LISTED, "s/a"], ["s/c", "s/c"], {"s/a", "s/b"}, set())
    assert "a contract suite lists an id more than once" in problems
    assert "untested/python.yaml lists an id more than once" in problems


def test_reads_the_shared_suites_and_the_ledger() -> None:
    listed = listed_contract_ids()
    assert "token-policy/grants-supported-scope-client-user" in listed
    assert set(ledger_ids()) <= set(listed)


def test_the_ledger_may_not_regain_a_case_the_base_covered() -> None:
    assert grown_ledger(LISTED, ["s/c"], ["s/c", "s/a"]) == ["s/a"]


def test_the_ledger_may_gain_a_case_new_to_the_suites() -> None:
    assert grown_ledger(LISTED, ["s/c"], ["s/c", "s/new"]) == []
    assert grown_ledger(LISTED, ["s/c"], []) == []


def test_reads_the_suites_and_ledger_at_a_revision() -> None:
    assert main(["HEAD"]) == 0


def test_an_inapplicable_case_is_covered_while_its_counterparts_pass() -> None:
    assert coverage_problems(LISTED, [], {"s/a", "s/b"}, set(LISTED), {"s/c": ["s/a"]}) == []


def test_an_inapplicable_case_fails_when_a_counterpart_does_not_pass() -> None:
    assert coverage_problems(LISTED, [], {"s/a"}, set(LISTED), {"s/c": ["s/b"]}) == [
        "s/b has no passing Python test",
        "s/c is inapplicable only while s/b passes, and it has no passing test",
    ]


def test_refuses_an_inapplicable_case_that_passes_unknown_or_doubly_listed() -> None:
    problems = coverage_problems(
        LISTED,
        ["s/b"],
        {"s/a", "s/c"},
        set(LISTED),
        {"s/c": ["s/a"], "s/b": ["s/a"], "s/x": ["s/a"]},
    )
    assert "s/c passes, so remove it from inapplicable in untested/python.yaml" in problems
    assert "s/b is both untested and inapplicable in untested/python.yaml" in problems
    assert "untested/python.yaml marks s/x inapplicable, which no suite lists" in problems


def test_inapplicable_entries_need_a_reason_and_requires(tmp_path: Path) -> None:
    ledger = tmp_path / "conformance" / "contracts" / "untested"
    ledger.mkdir(parents=True)
    (ledger / "python.yaml").write_text("inapplicable:\n  - id: s/c\n    requires: [s/a]\n")
    with pytest.raises(ValueError, match="needs a reason"):
        inapplicable_entries(tmp_path)
    (ledger / "python.yaml").write_text("inapplicable:\n  - id: s/c\n    reason: r\n")
    with pytest.raises(ValueError, match="needs a reason"):
        inapplicable_entries(tmp_path)

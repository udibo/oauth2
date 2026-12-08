"""The contract coverage gate refuses every gap it is meant to catch."""

from __future__ import annotations

from tests._contract_coverage import coverage_problems, ledger_ids, listed_contract_ids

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

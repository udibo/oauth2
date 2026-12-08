"""Compare passing contract tests with the shared suites and the Python ledger."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]


def listed_contract_ids(root: Path = ROOT) -> list[str]:
    """Every case id the shared contract suites list, in file order."""
    ids: list[str] = []
    for path in sorted((root / "conformance" / "contracts").glob("*.yaml")):
        suite = yaml.safe_load(path.read_text(encoding="utf-8"))
        ids.extend(str(case["id"]) for case in suite["cases"])
    return ids


def ledger_ids(root: Path = ROOT) -> list[str]:
    """The ids ``conformance/contracts/untested/python.yaml`` lists."""
    path = root / "conformance" / "contracts" / "untested" / "python.yaml"
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries: list[Any] = data.get("ids") or []
    return [str(entry) for entry in entries]


def coverage_problems(
    listed: list[str], ledger: list[str], passed: set[str], seen: set[str]
) -> list[str]:
    """Compare passing contract tests with the shared suites and the ledger."""
    problems: list[str] = []
    known = set(listed)
    untested = set(ledger)
    if len(known) != len(listed):
        problems.append("a contract suite lists an id more than once")
    if len(untested) != len(ledger):
        problems.append("untested/python.yaml lists an id more than once")
    problems.extend(
        f"{case} has no passing Python test"
        for case in listed
        if case not in passed and case not in untested
    )
    problems.extend(
        f"a test is marked contract({case}), which no contract suite lists"
        for case in sorted(seen - known)
    )
    problems.extend(
        f"{case} passes, so remove it from untested/python.yaml"
        for case in sorted(untested & passed)
    )
    problems.extend(
        f"untested/python.yaml lists {case}, which no contract suite lists"
        for case in sorted(untested - known)
    )
    return problems

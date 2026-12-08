"""Compare passing contract tests with the shared suites and the Python ledger."""

from __future__ import annotations

import io
import subprocess
import sys
import tarfile
import tempfile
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


def inapplicable_entries(root: Path = ROOT) -> dict[str, list[str]]:
    """The ``inapplicable`` entries of the Python ledger: each id with the cases it requires.

    An inapplicable case only skips in Python: it names a gap (such as
    ``revoke_code`` ignoring the presenting client, or the independent-handle
    cases not running) that the cases under ``requires`` close. It is covered
    while every case it requires passes.

    Raises:
        ValueError: When an entry has no reason or no required cases.

    """
    path = root / "conformance" / "contracts" / "untested" / "python.yaml"
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    entries: list[dict[str, Any]] = data.get("inapplicable") or []
    result: dict[str, list[str]] = {}
    for entry in entries:
        case = str(entry.get("id", ""))
        requires: list[Any] = entry.get("requires") or []
        if not entry.get("reason") or not requires:
            raise ValueError(
                f"untested/python.yaml: inapplicable {case!r} needs a reason and requires"
            )
        result[case] = [str(required) for required in requires]
    return result


def coverage_problems(
    listed: list[str],
    ledger: list[str],
    passed: set[str],
    seen: set[str],
    inapplicable: dict[str, list[str]] | None = None,
) -> list[str]:
    """Compare passing contract tests with the shared suites and the ledger."""
    inapplicable = inapplicable or {}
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
        if case not in passed and case not in untested and case not in inapplicable
    )
    for case, requires in sorted(inapplicable.items()):
        if case not in known:
            problems.append(f"untested/python.yaml marks {case} inapplicable, which no suite lists")
        elif case in passed:
            problems.append(
                f"{case} passes, so remove it from inapplicable in untested/python.yaml"
            )
        if case in untested:
            problems.append(f"{case} is both untested and inapplicable in untested/python.yaml")
        problems.extend(
            f"{case} is inapplicable only while {required} passes, and it has no passing test"
            for required in requires
            if required not in passed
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


def grown_ledger(base_listed: list[str], base_ledger: list[str], ledger: list[str]) -> list[str]:
    """Ids the ledger gained that the base already listed: coverage that went away.

    A case new to the shared suites may join the ledger, as a shared change
    lands with an entry in each language's ledger; any other addition means a
    passing test was dropped.
    """
    known, untested = set(base_listed), set(base_ledger)
    return [case for case in ledger if case in known and case not in untested]


def _ids_at(revision: str, root: Path = ROOT) -> tuple[list[str], list[str] | None]:
    with tempfile.TemporaryDirectory() as directory:
        target = Path(directory)
        archive = subprocess.run(
            ["git", "-C", str(root), "archive", revision, "conformance/contracts"],
            check=True,
            capture_output=True,
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(target, filter="data")
        ledger = target / "conformance" / "contracts" / "untested" / "python.yaml"
        if not ledger.exists():
            return listed_contract_ids(target), None
        return listed_contract_ids(target), [*ledger_ids(target), *inapplicable_entries(target)]


def main(argv: list[str]) -> int:
    """``python -m tests._contract_coverage <base>``: fail when the ledger grew since ``base``."""
    base_listed, base_ledger = _ids_at(argv[0])
    if base_ledger is None:
        print("contract-coverage: the base has no Python ledger yet")
        return 0
    grown = grown_ledger(base_listed, base_ledger, [*ledger_ids(), *inapplicable_entries()])
    for case in grown:
        print(f"contract-coverage: {case} has a test on the base branch; keep it passing")
    return 1 if grown else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

"""Check coverage per package against ``coverage-floors.json``.

Run after the test suite, from ``python/``::

    uv run coverage json -o coverage.json
    uv run python scripts/coverage_floors.py coverage.json

Coverage counts statements and branches together, as ``coverage report``
does. A package is a top-level subpackage of ``udibo.oauth2`` (``.`` for the
modules beside ``__init__.py``), and ``identity`` splits into its own
subpackages. Every package must have a floor, so a new one cannot go
unchecked. ``file`` is a floor every single source file must reach, so a
package average cannot hide one file whose refusal paths never run.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PREFIX = "src/udibo/oauth2/"


def package_of(path: str) -> str:
    """The package a source file counts toward."""
    parts = path.replace("\\", "/").split(PREFIX, 1)[-1].split("/")
    if len(parts) == 1:
        return "."
    if parts[0] == "identity" and len(parts) > 2:  # identity/<subpackage>/<file>
        return f"identity/{parts[1]}"
    return parts[0]


def file_percentages(report: dict[str, object]) -> dict[str, float]:
    """Coverage of each source file, as a percentage."""
    files = report["files"]
    assert isinstance(files, dict)
    result: dict[str, float] = {}
    for path, data in files.items():
        summary = data["summary"]
        covered = summary["covered_lines"] + summary.get("covered_branches", 0)
        total = summary["num_statements"] + summary.get("num_branches", 0)
        if total:
            name = path.replace("\\", "/").split(PREFIX, 1)[-1]
            result[name] = 100 * covered / total
    return result


def percentages(report: dict[str, object]) -> tuple[dict[str, float], float]:
    """Coverage per package and in total, as percentages."""
    sums: defaultdict[str, list[int]] = defaultdict(lambda: [0, 0])
    files = report["files"]
    assert isinstance(files, dict)
    for path, data in files.items():
        summary = data["summary"]
        covered = summary["covered_lines"] + summary.get("covered_branches", 0)
        total = summary["num_statements"] + summary.get("num_branches", 0)
        sums[package_of(path)][0] += covered
        sums[package_of(path)][1] += total
    per_package = {name: 100 * covered / total for name, (covered, total) in sums.items() if total}
    totals = report["totals"]
    assert isinstance(totals, dict)
    return per_package, float(totals["percent_covered"])


def main(argv: list[str]) -> int:
    """Print the table and answer 1 when a package is under its floor."""
    if len(argv) != 1:
        print("usage: coverage_floors.py coverage.json", file=sys.stderr)
        return 2
    report = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    floors = json.loads((ROOT / "coverage-floors.json").read_text(encoding="utf-8"))
    per_package, total = percentages(report)
    failures: list[str] = []
    for name in sorted(per_package):
        floor = floors["packages"].get(name)
        print(f"{name:20} {per_package[name]:6.2f}%  floor {floor if floor is not None else '-'}")
        if floor is None:
            failures.append(f"{name} has no floor in coverage-floors.json")
        elif per_package[name] < floor:
            failures.append(f"{name} is at {per_package[name]:.2f}%, under its floor {floor}%")
    print(f"{'total':20} {total:6.2f}%  floor {floors['total']}")
    if total < floors["total"]:
        failures.append(f"total is at {total:.2f}%, under its floor {floors['total']}%")
    file_floor = floors["file"]
    failures += [
        f"{name} is at {percent:.2f}%, under the per-file floor {file_floor}%"
        for name, percent in sorted(file_percentages(report).items())
        if percent < file_floor
    ]
    failures += [
        f"{name} has a floor but no coverage"
        for name in floors["packages"]
        if name not in per_package
    ]
    for failure in failures:
        print(f"error: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

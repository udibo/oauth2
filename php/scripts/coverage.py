"""Gate the package total and each shipped file from PHPUnit Clover output."""
import json
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

project = ET.parse("coverage.xml").find("project")
files = {Path(f.attrib["name"]).resolve(): f.find("metrics") for f in project.iter("file")}
roots = {"udibo/oauth2-symfony": Path("symfony/src"), "udibo/oauth2": Path("src"), "udibo/oauth2-laravel": Path("laravel/src")}
if not files or files.keys() != {p.resolve() for root in roots.values() for p in root.rglob("*.php")}:
    sys.exit("Clover file inventory does not match src/")
rows = ["| Package or file | Lines | Coverage | Floor |", "|---|---:|---:|---:|"]
floors = json.loads(Path("coverage-floors.json").read_text())
if floors["packages"].keys() != roots.keys():
    sys.exit("Package floors do not match the package inventory")


def counts(metrics):
    return int(metrics.attrib["coveredstatements"]), int(metrics.attrib["statements"])


results = {"total": counts(project.find("metrics"))}
for package, root in roots.items():
    lines = [counts(m) for path, m in files.items() if path.is_relative_to(root.resolve())]
    if not lines:
        sys.exit(f"No coverage for {package}")
    results[package] = tuple(map(sum, zip(*lines)))
results.update({path: counts(m) for path, m in files.items()})
failed = False
for name, (hit, total) in results.items():
    floor = floors["total"] if name == "total" else floors["packages"][name] if isinstance(name, str) else floors["file"]
    if not total and isinstance(name, Path):
        rows.append(f"| {name.relative_to(Path.cwd())} | no executable lines | - | - |")
        continue
    percent = 100 * hit / total if total else 0
    failed |= percent < floor
    label = name if isinstance(name, str) else name.relative_to(Path.cwd())
    rows.append(f"| {label} | {hit}/{total} | {percent:.2f}% | {floor}% |")
report = "\n".join(rows)
print(report)
if "GITHUB_STEP_SUMMARY" in os.environ:
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
        print(report, file=summary)
sys.exit(int(failed))

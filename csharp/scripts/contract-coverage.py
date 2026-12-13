"""Pair the xUnit YAML inventory check with evidence for every contract tag."""
import argparse
import json
from pathlib import Path
import re

parser = argparse.ArgumentParser()
parser.add_argument("--language", choices=["csharp"], required=True)
parser.add_argument("report", type=Path)
args = parser.parse_args()
tests = json.loads(args.report.read_text(encoding="utf-8-sig"))["results"]["tests"]
passed = {test["name"] for test in tests if test["status"] == "passed"}
if "Udibo.OAuth2.Tests.DiscoveryCases.Inventory" not in passed:
    raise SystemExit("Missing contract id, rule and pending ledger check")

tags = []
for source in Path("src/Udibo.OAuth2.Testing/Contracts").rglob("*.cs"):
    tags.extend(re.findall(r"\[contract:([a-z0-9/-]+)\]", source.read_text(encoding="utf-8")))
if not tags or len(set(tags)) != len(tags):
    raise SystemExit("Missing or duplicate C# contract tags")
ran = set()
for test in tests:
    name = test["name"]
    match = re.fullmatch(r"([a-z0-9/-]+)(?: [^(]+)?\(test: \1\)", name)
    if not match:
        continue
    if test["status"] != "passed":
        raise SystemExit("Contract did not pass: " + name)
    ran.add(match[1])
if set(tags) != ran:
    raise SystemExit(f"Tagged but not passed: {set(tags)-ran}. Passed but not tagged: {ran-set(tags)}")
diagnostics = {key for key in ran if key.startswith("token-store/revokecode/revokecode-ignores-")}
print(f"Passed {len(ran - diagnostics)} distinct C# behavior contracts and verified {len(diagnostics)} strict-store diagnostics")

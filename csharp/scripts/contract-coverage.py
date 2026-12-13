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

# Inventory validates the YAML and matches every reason to the public kit.
# Require the simple block form here so an unrecognized prerequisite fails CI.
ledger = Path("../conformance/contracts/untested/csharp.yaml").read_text(encoding="utf-8")
profiles = {}
reasons = {}
for block in ledger.split("\ninapplicable:\n", 1)[1].split("  - id: "):
    if not block:
        continue
    lines = block.strip().splitlines()
    if len(lines) < 4 or not lines[1].startswith("    reason: ") or lines[2] != "    requires:":
        raise SystemExit("Invalid profile: " + block)
    key = lines[0]
    required = [line.removeprefix("      - ") for line in lines[3:]]
    if key in profiles or any(item not in tags or item.split("/")[0] != key.split("/")[0]
                              for item in required):
        raise SystemExit("Invalid counterparts: " + block)
    profiles[key] = required
    reasons[key] = lines[1].removeprefix("    reason: ").strip()
    if not reasons[key]:
        raise SystemExit("Empty skip reason: " + key)

independent = {
    "discovery-cache/serves-fresh-entry-without-loading",
    "discovery-cache/does-not-keep-failed-load",
    "discovery-cache/loads-not-coalesced-overlapping-callers",
}
expected = {(key, None) for key in tags if key != "discovery-cache/loads-not-coalesced-overlapping-callers"}
expected.update((key, " independent") for key in independent)
for key in tags:
    if key.startswith("session-store/"):
        expected.remove((key, None))
        if not key.endswith(("/reports-max-age-was-built", "/stops-reading-session-older-than")):
            expected.add((key, " memory"))
        if not key.startswith("session-store/withrefreshlock") and not key.endswith("/destroy-removes-session"):
            expected.add((key, " cookie"))
    if key.startswith("otp-store/"):
        expected.remove((key, None))
        if not key.endswith(("/store-keeping-code-per-pair", "/replaces-pairs-active-code")):
            expected.add((key, " multiple"))
        if not key.endswith(("/returns-greatest-createdat-not-last", "/leaves-code-newer-than-claimed",
                             "/retires-nothing-claim-fails", "/deactivates-only-named-record")):
            expected.add((key, " single"))
    if key.startswith("auth-request-storage/"):
        expected.remove((key, None))
        if not key.endswith("/clears-every-record"):
            expected.add((key, " shared"))
        if not key.endswith(("/leaves-every-progress-record-place", "/removes-record-past-any-lifetime")):
            expected.add((key, " private"))
ran = set()
skipped = set()
for test in tests:
    name = test["name"]
    match = re.fullmatch(r"([a-z0-9/-]+)( [^(]+)?\(test: \1\)", name)
    extra = test.get("extra") or {}
    adapter = extra.get("type") == "Udibo.OAuth2.Tests.DiscoveryCases" and extra.get("method") == "ContractAsync"
    if test["status"] == "failed" or bool(match) != adapter:
        raise SystemExit("Failed test or unexpected contract adapter: " + name)
    if not match:
        continue
    key, fixture = match.groups()
    if (key, fixture) in ran or (key, fixture) in skipped:
        raise SystemExit("Duplicate result: " + name)
    if test["status"] == "skipped" and key in profiles and extra.get("reason") == reasons[key]:
        skipped.add((key, fixture))
    elif test["status"] == "passed" and key not in profiles:
        ran.add((key, fixture))
    else:
        raise SystemExit("Unexpected contract result: " + name)
if ran | skipped != expected:
    raise SystemExit(f"Missing or unexpected contract fixtures: {expected ^ (ran | skipped)}")
for key, fixture in skipped:
    for required in profiles[key]:
        if (required, fixture) not in ran:
            raise SystemExit(f"{key} requires passing {required} in fixture {fixture!r}")
if set(profiles) != {key for key, _ in skipped}:
    raise SystemExit("Missing or stale inapplicable profile")
passing = {key for key, _ in ran}
covered = passing | set(profiles)
if set(tags) != covered:
    raise SystemExit(f"Tagged but not covered: {set(tags)-covered}. Unregistered: {covered-set(tags)}")
print(f"Passed {len(passing)} distinct C# behavior contracts, {len(profiles)} inapplicable profiles")

"""Require an explicit disposition for each spec and vector file."""
import argparse
import hashlib
import json
from pathlib import Path
import re

parser = argparse.ArgumentParser()
parser.add_argument("--evidence", type=Path, required=True)
parser.add_argument("--report", type=Path, required=True)
args = parser.parse_args()
events = json.loads(args.report.read_text(encoding="utf-8-sig"))["results"]["tests"]
passed = {event["name"] for event in events if event["status"] == "passed"}
loads = set(args.evidence.read_text(encoding="utf-8").splitlines())
inventory = Path("VECTORS.md").read_text(encoding="utf-8")
entries = re.findall(r"^\| `([^`]+)` \| (.+?) \|$", inventory, re.M)
files = sorted(Path("../spec").glob("*.yaml")) + sorted(Path("../conformance/vectors").glob("*.json"))
if [path for path, _ in entries] != [file.as_posix() for file in files]:
    raise ValueError("Reconcile VECTORS.md with spec and conformance/vectors")
for path, test in entries:
    if test == "Pending #691":
        continue
    cls, name = test.split(".")
    if not re.search(rf"(?:void|Task) {name}\(", Path(f"tests/{cls}.cs").read_text(encoding="utf-8")):
        raise ValueError(f"{path} lists a missing replay")

    expected = "Udibo.OAuth2.Tests." + test
    if expected not in passed:
        raise ValueError(f"{path} was not replayed successfully by {test}")
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    relative = "/".join(path.split("/")[-2:])
    if f"{expected}\t{relative}\t{digest}" not in loads:
        raise ValueError(f"{test} did not load the current {path}")
pending = sum(test == "Pending #691" for _, test in entries)
print(f"Verified {len(entries)-pending} shared input replays, {pending} pending")

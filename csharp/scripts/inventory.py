"""Require an explicit disposition for each spec and vector file."""
from pathlib import Path
import re

inventory = Path("VECTORS.md").read_text()
entries = re.findall(r"^\| `([^`]+)` \| (.+?) \|$", inventory, re.M)
files = sorted(Path("../spec").glob("*.yaml")) + sorted(Path("../conformance/vectors").glob("*.json"))
if [path for path, _ in entries] != list(map(str, files)):
    raise ValueError("Reconcile VECTORS.md with spec and conformance/vectors")
for path, test in entries:
    if test == "Pending #691":
        continue
    cls, name = test.split(".")
    if not re.search(rf"(?:void|Task) {name}\(", Path(f"tests/{cls}.cs").read_text()):
        raise ValueError(f"{path} lists a missing replay")

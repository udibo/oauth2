"""Prove the gate rejects incomplete or mislabeled copies of the actual report."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8-sig"))


def reject(change):
    damaged = copy.deepcopy(report)
    change(damaged["results"]["tests"])
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "contracts.json"
        path.write_text(json.dumps(damaged), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "scripts/contract-coverage.py", "--language", "csharp", str(path)],
            capture_output=True, check=False,
        )
    if result.returncode != 1 or b"Traceback" in result.stderr:
        raise SystemExit(f"Gate did not reject malformed report cleanly: {result.stderr!r}")


def profile(rows):
    return next(row for row in rows if row["status"] == "skipped")


reject(lambda rows: rows.remove(next(row for row in rows if " independent(test:" in row["name"])))
reject(lambda rows: rows.remove(next(row for row in rows if "revokes-nothing-client-other-than" in row["name"])))
reject(lambda rows: profile(rows)["extra"].update(reason="unexpected"))
reject(lambda rows: profile(rows)["extra"].update(type="Unrelated"))
reject(lambda rows: profile(rows).update(status="passed"))
reject(lambda rows: rows.append(profile(rows)))
reject(lambda rows: rows.append(dict(name="unrelated", status="failed")))
reject(lambda rows: rows.remove(next(row for row in rows if " cookie(test:" in row["name"])))

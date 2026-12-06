"""Builds and tests each example as a project outside the workspace.

Each example is copied to its own directory with a manifest that names every
dependency directly (no `workspace = true`, no workspace lints), so it builds
the way a consumer's project does: only the features it asks for, against the
crates by path. The workspace's Cargo.lock is copied so versions match CI.

Usage: python3 scripts/consumer-smoke.py [example ...]
"""

import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

RUST = Path(__file__).resolve().parent.parent


def value(item):
    if isinstance(item, bool):
        return "true" if item else "false"
    if isinstance(item, str):
        return json.dumps(item)
    if isinstance(item, list):
        return "[" + ", ".join(value(entry) for entry in item) + "]"
    if isinstance(item, dict):
        return "{ " + ", ".join(f"{key} = {value(entry)}" for key, entry in item.items()) + " }"
    raise TypeError(item)


def resolve(name, spec, workspace_deps, example_dir):
    if isinstance(spec, str):
        return {"version": spec}
    spec = dict(spec)
    if spec.pop("workspace", False):
        base = workspace_deps[name]
        base = {"version": base} if isinstance(base, str) else dict(base)
        features = base.get("features", []) + spec.pop("features", [])
        base.update(spec)
        if features:
            base["features"] = sorted(set(features))
        spec = base
        if "path" in spec:
            spec["path"] = str((RUST / spec["path"]).resolve())
    elif "path" in spec:
        spec["path"] = str((example_dir / spec["path"]).resolve())
    if "path" in spec:
        spec.pop("version", None)
    return spec


def manifest(example_dir):
    root = tomllib.loads((RUST / "Cargo.toml").read_text())
    workspace_package = root["workspace"]["package"]
    workspace_deps = root["workspace"]["dependencies"]
    own = tomllib.loads((example_dir / "Cargo.toml").read_text())
    lines = ["[package]"]
    for key, entry in own["package"].items():
        if isinstance(entry, dict) and entry.get("workspace"):
            entry = workspace_package[key]
        lines.append(f"{key} = {value(entry)}")
    for table in ("dependencies", "dev-dependencies"):
        if table not in own:
            continue
        lines += ["", f"[{table}]"]
        for name, spec in own[table].items():
            lines.append(f"{name} = {value(resolve(name, spec, workspace_deps, example_dir))}")
    lines += ["", "[workspace]", ""]
    return "\n".join(lines)


def main(names):
    examples = sorted((RUST / "examples").iterdir())
    if names:
        examples = [path for path in examples if path.name in names]
    with tempfile.TemporaryDirectory() as scratch:
        for example in examples:
            target = Path(scratch) / example.name
            shutil.copytree(example, target, ignore=shutil.ignore_patterns("target", "Cargo.toml"))
            (target / "Cargo.toml").write_text(manifest(example))
            shutil.copy(RUST / "Cargo.lock", target / "Cargo.lock")
            shutil.copytree(RUST / ".cargo", target / ".cargo")
            print(f"consumer-smoke: {example.name}", flush=True)
            subprocess.run(
                ["cargo", "test", "--all-targets", "--target-dir", str(RUST / "target" / "consumer-smoke")],
                cwd=target,
                check=True,
            )


if __name__ == "__main__":
    main(sys.argv[1:])

"""Prepare the agent skill and Cargo examples after release-plz updates the workspace."""

import re
import subprocess
import tomllib
from pathlib import Path

CRATE = r"udibo-oauth2(?:-(?:axum|identity|cli|testing))?"
PIN = re.compile(
    rf'(?m)^(\s*{CRATE}\s*=\s*(?:\{{[^\n}}]*?\bversion\s*=\s*)?"=?)'
    r'\d+\.\d+(\.\d+)?(?=")'
)


def docs_at_version(source: str, version: str) -> str:
    """Preserve short compatible requirements and exact pins."""
    return PIN.sub(
        lambda m: m[1] + (version if m[2] else version.rsplit(".", 1)[0]), source
    )


def prepare(root: Path) -> None:
    version = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"][
        "version"
    ]
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError(f"Expected stable workspace version, got {version}")
    skill = root / "crates/udibo-oauth2/skills/udibo-oauth2-rust/SKILL.md"
    text = skill.read_text()
    for field, value in [("version", version), ("targets", "udibo-oauth2@" + version)]:
        text, count = re.subn(
            rf'(?m)^  {field}: "[^"]*"$', f'  {field}: "{value}"', text
        )
        if count != 1:
            raise ValueError(f"Expected one skill {field}")
    skill.write_text(docs_at_version(text, version))
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "README.md", "crates/*/README.md", "docs/*.md"],
        cwd=root,
        text=True,
    )
    for name in filter(None, tracked.split("\0")):
        path = root / name
        source = path.read_text()
        updated = docs_at_version(source, version)
        if source != updated:
            path.write_text(updated)


if __name__ == "__main__":
    prepare(Path(__file__).resolve().parents[1])

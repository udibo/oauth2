"""Decide and prepare the next udibo-oauth2 release, as Go's internal/release does.

Only commits since the last ``python/v*`` tag that change a file the
distribution ships count, and their Conventional Commit types choose the bump:
``feat`` is minor; ``fix``, ``perf``, ``revert`` and ``chore(deps)`` or
``build(deps)`` are patch; a breaking change is major, or minor before 1.0, as
the TypeScript, Rust and Go releases do.

When ``pyproject.toml`` already names a version above the last tag, that
version was prepared by hand (its changelog section written in a pull
request) and is released as it is. Otherwise the script bumps
``pyproject.toml``, ``uv.lock`` and the agent skill, and adds a changelog
section listing the commits.

Run from the repository root::

    python3 python/scripts/release.py HEAD

It prints JSON with ``tag``, ``version`` and ``notes``, or nothing when there
is nothing to release. It uses only the standard library.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

TAG_PREFIX = "python/v"
_TAG = re.compile(r"^python/v(\d+)\.(\d+)\.(\d+)$")
_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_HEADER = re.compile(r"^(\w+)(?:\(([^)]*)\))?(!)?: (.+)$")
_SECTIONS = ("Breaking changes", "Features", "Bug fixes", "Performance", "Reverts", "Dependencies")
NONE, PATCH, MINOR, MAJOR = 0, 1, 2, 3

Version = tuple[int, int, int]


@dataclass(frozen=True)
class Commit:
    """One commit: its hash, full message and the repository paths it changes."""

    hash: str
    message: str
    files: tuple[str, ...]


@dataclass(frozen=True)
class Plan:
    """The release to make."""

    version: Version
    notes: str
    prepared: bool
    """Whether pyproject.toml already named this version (prepared by hand)."""

    @property
    def tag(self) -> str:
        """The git tag, ``python/vX.Y.Z``."""
        return TAG_PREFIX + text(self.version)


def text(version: Version) -> str:
    """``X.Y.Z``."""
    return ".".join(str(part) for part in version)


def parse_version(value: str) -> Version | None:
    """``X.Y.Z`` as a tuple, or ``None`` for anything else (pre-releases included)."""
    match = _VERSION.match(value)
    return None if match is None else (int(match[1]), int(match[2]), int(match[3]))


def shipped(path: str) -> bool:
    """Whether a repository-root path changes what an installer of udibo-oauth2 gets."""
    return path.startswith("python/src/") or path in {
        "python/pyproject.toml",
        "python/README.md",
        "python/LICENSE",
    }


def classify(message: str, *, stable: bool) -> tuple[int, str, str]:
    """The bump, changelog section and subject of a Conventional Commit message."""
    lines = message.strip().splitlines() or [""]
    match = _HEADER.match(lines[0])
    if match is None:
        return NONE, "", lines[0]
    kind, scope, bang, subject = match[1], match[2] or "", match[3], match[4]
    breaking = bang == "!" or any(
        line.startswith(("BREAKING CHANGE:", "BREAKING-CHANGE:")) for line in lines[1:]
    )
    if breaking:
        return (MAJOR if stable else MINOR), "Breaking changes", subject
    found = {
        "feat": (MINOR, "Features"),
        "fix": (PATCH, "Bug fixes"),
        "perf": (PATCH, "Performance"),
        "revert": (PATCH, "Reverts"),
    }.get(kind)
    if found is None and kind in {"build", "chore"} and scope == "deps":
        found = (PATCH, "Dependencies")
    if found is None:
        return NONE, "", subject
    return found[0], found[1], subject


def bumped(last: Version, level: int) -> Version:
    """``last`` raised by ``level``."""
    major, minor, patch = last
    if level == MAJOR:
        return (major + 1, 0, 0)
    if level == MINOR:
        return (major, minor + 1, 0)
    return (major, minor, patch + 1)


def notes_for(last: Version, commits: list[Commit]) -> tuple[int, str]:
    """The bump the commits call for and their release notes."""
    level = NONE
    sections: dict[str, list[str]] = {}
    for commit in commits:
        if not any(shipped(path) for path in commit.files):
            continue
        bump, section, subject = classify(commit.message, stable=last[0] >= 1)
        if bump == NONE:
            continue
        level = max(level, bump)
        sections.setdefault(section, []).append(f"- {subject} ({commit.hash[:8]})")
    parts = [
        f"### {section}\n\n" + "\n".join(sorted(sections[section]))
        for section in _SECTIONS
        if section in sections
    ]
    return level, "\n\n".join(parts) + "\n" if parts else ""


def changelog_section(changelog: str, version: Version) -> str | None:
    """The body of the changelog's section for ``version``, if it has one."""
    heading = re.compile(rf"^## \[?{re.escape(text(version))}\]?[ (].*$", re.MULTILINE)
    match = heading.search(changelog)
    if match is None:
        return None
    rest = changelog[match.end() :]
    following = re.search(r"^## ", rest, re.MULTILINE)
    return (rest if following is None else rest[: following.start()]).strip() + "\n"


def plan(last: Version, current: Version, commits: list[Commit], changelog: str) -> Plan | None:
    """The release to make after ``last``, or ``None``."""
    if current > last:
        notes = changelog_section(changelog, current)
        if notes is None:
            notes = notes_for(last, commits)[1] or "No user-facing changes.\n"
        return Plan(current, notes, prepared=True)
    level, notes = notes_for(last, commits)
    if level == NONE:
        return None
    return Plan(bumped(last, level), notes, prepared=False)


def with_entry(changelog: str, release: Plan, date: datetime) -> str:
    """``changelog`` with the release's section above every earlier one."""
    version = text(release.version)
    entry = (
        f"## [{version}](https://github.com/udibo/oauth2/releases/tag/python%2Fv{version}) "
        f"({date:%Y-%m-%d})\n\n{release.notes}\n"
    )
    first = re.search(r"^## ", changelog, re.MULTILINE)
    if first is None:
        return changelog.rstrip("\n") + "\n\n" + entry
    return changelog[: first.start()] + entry + changelog[first.start() :]


def with_version(pyproject: str, version: Version) -> str:
    """``pyproject.toml`` with its project version set."""
    return re.sub(r'(?m)^version = "[^"]*"$', f'version = "{text(version)}"', pyproject, count=1)


def lock_with_version(lock: str, version: Version) -> str:
    """``uv.lock`` with the editable udibo-oauth2 entry at ``version``."""
    return re.sub(
        r'(?m)^(name = "udibo-oauth2"\nversion = )"[^"]*"$', rf'\g<1>"{text(version)}"', lock
    )


def skill_with_version(skill: str, version: Version) -> str:
    """The agent skill with its metadata and install pins at ``version``."""
    skill = re.sub(r'(?m)^  version: "[^"]*"$', f'  version: "{text(version)}"', skill)
    return re.sub(
        r"(udibo-oauth2(?:\[[a-z,]+\])?==)[0-9][^\s\"']*", rf"\g<1>{text(version)}", skill
    )


def update_docs(root: Path, version: Version) -> None:
    """Stage only changed install examples alongside the workflow's fixed file list."""
    paths = _git("-C", str(root), "ls-files", "-z", "--", "README.md", "docs/*.md")
    changes: dict[Path, str] = {}
    for name in paths.split("\0"):
        path = root / name
        if not path.is_file():
            continue
        before = path.read_text(encoding="utf-8")
        after = re.sub(
            r"(?<![\w-])(udibo-oauth2(?:\[[\w,.-]+\])?==)\d+\.\d+\.\d+(?![\w.+-])",
            rf"\g<1>{text(version)}",
            before,
        )
        if before != after:
            _git("diff", "--quiet", "HEAD", "--", str(path))
            changes[path] = after
    for path, content in changes.items():
        path.write_text(content, encoding="utf-8")
        _git("add", "--", str(path))


def _git(*args: str) -> str:
    # Runs git on this repository with fixed arguments.
    result = subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _lines(value: str) -> list[str]:
    return value.splitlines() if value else []


def read_history(head: str) -> tuple[Version, list[Commit]] | None:
    """The last released version merged into ``head`` and the commits since.

    ``None`` when a ``python/v*`` tag is not merged into ``head``: a newer run
    has released past it.
    """
    if _lines(_git("tag", "--no-merged", head, "--list", f"{TAG_PREFIX}*")):
        return None
    tags = [
        (version, tag)
        for tag in _lines(_git("tag", "--merged", head, "--list", f"{TAG_PREFIX}*"))
        if (version := _tag_version(tag)) is not None
    ]
    if not tags:
        raise SystemExit(f"no {TAG_PREFIX}* tag is an ancestor of {head}")
    last, last_tag = max(tags)
    commits = [
        Commit(
            commit,
            _git("log", "-1", "--format=%B", commit),
            tuple(
                _lines(_git("diff-tree", "--root", "--no-commit-id", "--name-only", "-r", commit))
            ),
        )
        for commit in _lines(_git("rev-list", "--reverse", f"{last_tag}..{head}"))
    ]
    return last, commits


def _tag_version(tag: str) -> Version | None:
    match = _TAG.match(tag)
    return None if match is None else (int(match[1]), int(match[2]), int(match[3]))


def main(argv: list[str] | None = None) -> int:
    """Print the plan and, unless ``--dry-run``, write the bumped files."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("head", nargs="?", default="HEAD")
    parser.add_argument("--root", type=Path, default=Path("python"))
    parser.add_argument("--dry-run", action="store_true")
    arguments = parser.parse_args(argv)
    root: Path = arguments.root
    history = read_history(arguments.head)
    if history is None:
        return 0
    last, commits = history
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    current = parse_version(tomllib.loads(pyproject)["project"]["version"])
    if current is None:
        raise SystemExit("pyproject.toml's version is not X.Y.Z")
    changelog_path = root / "CHANGELOG.md"
    changelog = changelog_path.read_text(encoding="utf-8")
    release = plan(last, current, commits, changelog)
    if release is None:
        return 0
    if not arguments.dry_run:
        update_docs(root, release.version)
    if not arguments.dry_run and not release.prepared:
        files = {
            root / "pyproject.toml": with_version(pyproject, release.version),
            changelog_path: with_entry(changelog, release, datetime.now(UTC)),
        }
        lock = root / "uv.lock"
        files[lock] = lock_with_version(lock.read_text(encoding="utf-8"), release.version)
        skill = root / "skills" / "udibo-oauth2-python" / "SKILL.md"
        files[skill] = skill_with_version(skill.read_text(encoding="utf-8"), release.version)
        for path, content in files.items():
            path.write_text(content, encoding="utf-8")
    json.dump(
        {"tag": release.tag, "version": text(release.version), "notes": release.notes},
        sys.stdout,
    )
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

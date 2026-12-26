"""Plan PHP releases from shipped files. Run from the repository root."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

TAG_PREFIX = "php/v"
_TAG = re.compile(r"^php/v(\d+)\.(\d+)\.(\d+)$")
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
    """Whether composer.json already named this version (prepared by hand)."""

    @property
    def tag(self) -> str:
        """The git tag, ``php/vX.Y.Z``."""
        return TAG_PREFIX + text(self.version)


def text(version: Version) -> str:
    """``X.Y.Z``."""
    return ".".join(str(part) for part in version)


def parse_version(value: str) -> Version | None:
    """``X.Y.Z`` as a tuple, or ``None`` for anything else (pre-releases included)."""
    match = _VERSION.match(value)
    return None if match is None else (int(match[1]), int(match[2]), int(match[3]))


def shipped(path: str) -> bool:
    """Whether a repository-root path changes what an installer of udibo/oauth2 gets."""
    if path.startswith(("php/laravel/", "php/symfony/")):
        relative = path.split("/", 2)[2]
        return relative.startswith(("src/", "examples/")) or relative in {
            "composer.json", "README.md", "LICENSE"
        }
    return path.startswith(("php/src/", "php/schema/", "php/resources/", "php/bin/", "php/examples/", "php/docs/", "php/skills/")) or path in {
        "php/composer.json",
        "php/README.md",
        "php/llms.txt",
        "php/LICENSE",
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
        f"## [{version}](https://github.com/udibo/oauth2/releases/tag/php%2Fv{version}) "
        f"({date:%Y-%m-%d})\n\n{release.notes}\n"
    )
    first = re.search(r"^## ", changelog, re.MULTILINE)
    if first is None:
        return changelog.rstrip("\n") + "\n\n" + entry
    return changelog[: first.start()] + entry + changelog[first.start() :]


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

    ``None`` when a ``php/v*`` tag is not merged into ``head``: a newer run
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
        return (0, 0, 0), []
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


def finalize_prepared(changelog: str, release: Plan, date: datetime) -> str:
    """Date an unreleased heading without overwriting hand-written release notes."""
    heading = f"## {text(release.version)}"
    return re.sub(rf"^{re.escape(heading)} \(unreleased\)$", f"{heading} ({date.date()})",
                  changelog, count=1, flags=re.MULTILINE)


def docs_at_version(source: str, target: str) -> str:
    """Keep Composer's caret and its original precision for adapter and core installs."""
    return re.sub(
        r'(?<![\w/-])(udibo/oauth2(?:-laravel|-symfony)?[:"](?:\s*:\s*")?\^?)\d+\.\d+(\.\d+)?(?![\w.+-])',
        lambda match: match[1] + (target if match[2] else target.rsplit(".", 1)[0]), source,
    )


def update_docs(root: Path, target: str) -> None:
    """The release workflow stages a fixed list. Include only the tracked docs we change."""
    changes = {}
    names = _git("-C", str(root), "ls-files", "-z", "--", "README.md", "docs/*.md")
    for name in names.split("\0"):
        if not name:
            continue
        path = root / name
        before = path.read_text(encoding="utf-8")
        after = docs_at_version(before, target)
        if before != after:
            _git("diff", "--quiet", "HEAD", "--", str(path))
            changes[path] = after
    for path, content in changes.items():
        path.write_text(content, encoding="utf-8")
        _git("add", "--", str(path))


def main(argv: list[str] | None = None) -> int:
    """Print the plan and, unless ``--dry-run``, write the bumped files."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("head", nargs="?", default="HEAD")
    parser.add_argument("--root", type=Path, default=Path("php"))
    parser.add_argument("--dry-run", action="store_true")
    arguments = parser.parse_args(argv)
    root: Path = arguments.root
    history = read_history(arguments.head)
    if history is None:
        return 0
    last, commits = history
    manifest = root / "composer.json"
    contents = manifest.read_text()
    current = parse_version(json.loads(contents)["extra"]["release-version"])
    if current is None or current < last:
        raise SystemExit("Invalid or stale PHP release version")
    changelog_path = root / "CHANGELOG.md"
    changelog = changelog_path.read_text(encoding="utf-8")
    release = plan(last, current, commits, changelog)
    if release is None:
        return 0
    if not arguments.dry_run:
        update_docs(root, text(release.version))
    if not arguments.dry_run and release.prepared:
        changelog_path.write_text(finalize_prepared(changelog, release, datetime.now(UTC)))
    if not arguments.dry_run and not release.prepared:
        old, new = text(current), text(release.version)
        manifest.write_text(contents.replace(f'"release-version": "{old}"', f'"release-version": "{new}"'))
        changelog_path.write_text(with_entry(changelog, release, datetime.now(UTC)))
        skill = root / "skills/udibo-oauth2-php/SKILL.md"
        skill.write_text(skill.read_text().replace(old, new))
        subprocess.run(["composer", "update", "--lock", "--no-install", "--no-plugins", "--no-scripts"],
                       cwd=root, check=True, stdout=sys.stderr)
    json.dump(
        {"tag": release.tag, "version": text(release.version), "notes": release.notes},
        sys.stdout,
    )
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

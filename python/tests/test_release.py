"""The release planner (``scripts/release.py``), which tags Python releases from commits."""

from __future__ import annotations

import json
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest

from ._shared import load_script

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "release.py"


def _release() -> ModuleType:
    return load_script("release", _SCRIPT)


release = _release()
SRC = ("python/src/udibo/oauth2/scope.py",)
CHANGELOG = "# Changelog\n\nIntro.\n\n## 0.1.0 (2026-12-10)\n\nFirst release.\n"


def commit(message: str, files: tuple[str, ...] = SRC, hash_: str = "abcdef0123456789") -> object:
    return release.Commit(hash_, message, files)


@pytest.mark.parametrize(
    ("message", "stable", "expected"),
    [
        ("feat(python): add a thing", False, (release.MINOR, "Features", "add a thing")),
        ("fix: mend", False, (release.PATCH, "Bug fixes", "mend")),
        ("perf(server): faster", False, (release.PATCH, "Performance", "faster")),
        ("revert: undo", False, (release.PATCH, "Reverts", "undo")),
        ("chore(deps): bump x", False, (release.PATCH, "Dependencies", "bump x")),
        ("build(deps): bump y", False, (release.PATCH, "Dependencies", "bump y")),
        ("chore: tidy", False, (release.NONE, "", "tidy")),
        ("docs(python): words", False, (release.NONE, "", "words")),
        ("fix(server)!: refuse", False, (release.MINOR, "Breaking changes", "refuse")),
        ("fix(server)!: refuse", True, (release.MAJOR, "Breaking changes", "refuse")),
        ("feat: x\n\nBREAKING CHANGE: y", False, (release.MINOR, "Breaking changes", "x")),
        ("not conventional", False, (release.NONE, "", "not conventional")),
    ],
)
def test_classify_follows_the_conventional_commit_types(
    message: str, stable: bool, expected: tuple[int, str, str]
) -> None:
    """Types pick the bump; a breaking change is minor before 1.0 and major after."""
    assert release.classify(message, stable=stable) == expected


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("python/src/udibo/oauth2/http.py", True),
        ("python/pyproject.toml", True),
        ("python/README.md", True),
        ("python/LICENSE", True),
        ("python/tests/test_http.py", False),
        ("python/docs/quickstart.md", False),
        ("python/CHANGELOG.md", False),
        ("python/uv.lock", False),
        ("typescript/src/mod.ts", False),
    ],
)
def test_only_files_the_distribution_ships_count(path: str, expected: bool) -> None:
    """Tests, docs, the lock and other languages never cut a Python release."""
    assert release.shipped(path) is expected


def test_nothing_to_release_without_a_releasing_commit_on_shipped_files() -> None:
    """A fix outside python/src or a docs commit inside it releases nothing."""
    commits = [
        commit("fix: elsewhere", ("typescript/src/mod.ts",)),
        commit("docs(python): words"),
        commit("test(python): more", ("python/tests/test_x.py",)),
    ]
    assert release.plan((0, 1, 0), (0, 1, 0), commits, CHANGELOG) is None


def test_the_highest_bump_wins_and_the_notes_list_each_commit() -> None:
    """A feature and a fix make a minor release listing both."""
    commits = [
        commit("fix(python): mend", hash_="1111111122222222"),
        commit("feat(python): add", hash_="3333333344444444"),
    ]
    planned = release.plan((0, 2, 0), (0, 2, 0), commits, CHANGELOG)
    assert planned is not None
    assert planned.tag == "python/v0.3.0"
    assert not planned.prepared
    assert planned.notes == (
        "### Features\n\n- add (33333333)\n\n### Bug fixes\n\n- mend (11111111)\n"
    )


def test_a_version_prepared_by_hand_is_released_with_its_own_notes() -> None:
    """pyproject above the last tag releases that version with its changelog section."""
    changelog = CHANGELOG.replace(
        "## 0.1.0", "## 0.2.0 (2026-12-11)\n\nHand-written.\n\n## 0.1.0", 1
    )
    planned = release.plan((0, 1, 0), (0, 2, 0), [commit("fix: x")], changelog)
    assert planned is not None
    assert (planned.tag, planned.notes, planned.prepared) == (
        "python/v0.2.0",
        "Hand-written.\n",
        True,
    )


def test_a_prepared_version_without_a_section_lists_its_commits() -> None:
    """A hand bump with no changelog section falls back to the commit list."""
    planned = release.plan((0, 1, 0), (0, 1, 1), [commit("fix: x")], CHANGELOG)
    assert planned is not None
    assert planned.notes == "### Bug fixes\n\n- x (abcdef01)\n"


def test_the_new_section_goes_above_every_earlier_one() -> None:
    """The intro stays first; the release is the newest section."""
    planned = release.Plan((0, 2, 0), "### Features\n\n- add (12345678)\n", prepared=False)
    updated = release.with_entry(CHANGELOG, planned, datetime(2026, 12, 12, tzinfo=UTC))
    assert updated == (
        "# Changelog\n\nIntro.\n\n"
        "## [0.2.0](https://github.com/udibo/oauth2/releases/tag/python%2Fv0.2.0) (2026-12-12)\n\n"
        "### Features\n\n- add (12345678)\n\n"
        "## 0.1.0 (2026-12-10)\n\nFirst release.\n"
    )
    assert release.changelog_section(updated, (0, 2, 0)) == "### Features\n\n- add (12345678)\n"


def test_the_version_moves_in_pyproject_the_lock_and_the_skill() -> None:
    """Every file that names the version names the release."""
    pyproject = '[project]\nname = "udibo-oauth2"\nversion = "0.2.0"\n'
    assert 'version = "0.3.0"' in release.with_version(pyproject, (0, 3, 0))
    lock = '[[package]]\nname = "other"\nversion = "0.2.0"\n\n[[package]]\nname = "udibo-oauth2"\nversion = "0.2.0"\n'
    moved = release.lock_with_version(lock, (0, 3, 0))
    assert moved.count('version = "0.2.0"') == 1
    assert 'name = "udibo-oauth2"\nversion = "0.3.0"' in moved
    skill = (
        '  version: "0.2.0"\n  targets: "udibo-oauth2==0.2.0"\n'
        'uv add "udibo-oauth2[fastapi]==0.2.0"\n'
    )
    assert release.skill_with_version(skill, (0, 3, 0)) == (
        '  version: "0.3.0"\n  targets: "udibo-oauth2==0.3.0"\n'
        'uv add "udibo-oauth2[fastapi]==0.3.0"\n'
    )


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_the_script_bumps_the_files_from_the_git_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """End to end on a scratch repository: a feat after the tag makes 0.2.0."""
    repo = tmp_path
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test")
    root = repo / "python"
    (root / "src" / "udibo" / "oauth2").mkdir(parents=True)
    (root / "skills" / "udibo-oauth2-python").mkdir(parents=True)
    (root / "pyproject.toml").write_text('[project]\nname = "udibo-oauth2"\nversion = "0.1.0"\n')
    (root / "uv.lock").write_text('[[package]]\nname = "udibo-oauth2"\nversion = "0.1.0"\n')
    (root / "CHANGELOG.md").write_text(CHANGELOG)
    (root / "skills" / "udibo-oauth2-python" / "SKILL.md").write_text(
        '  version: "0.1.0"\n  targets: "udibo-oauth2==0.1.0"\n'
    )
    (root / "src" / "udibo" / "oauth2" / "a.py").write_text("A = 1\n")
    guide = root / "docs/guides/api.md"
    guide.parent.mkdir(parents=True)
    guide.write_text('pip install "udibo-oauth2[fastapi]==0.0.3" other==0.0.3')
    (root / "README.md").write_text("udibo-oauth2==0.1.0 udibo-oauth2>=0.1")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "chore: start")
    draft = root / "docs/draft.md"
    draft.write_text("udibo-oauth2==0.0.1")
    _git(repo, "tag", "python/v0.1.0")
    (root / "src" / "udibo" / "oauth2" / "a.py").write_text("A = 2\n")
    _git(repo, "commit", "-q", "-am", "feat(python): change A")
    monkeypatch.chdir(repo)

    assert release.main(["HEAD"]) == 0

    output = json.loads(capsys.readouterr().out)
    assert (output["tag"], output["version"]) == ("python/v0.2.0", "0.2.0")
    assert output["notes"].startswith("### Features\n\n- change A (")
    assert 'version = "0.2.0"' in (root / "pyproject.toml").read_text()
    assert 'version = "0.2.0"' in (root / "uv.lock").read_text()
    assert "## [0.2.0]" in (root / "CHANGELOG.md").read_text()
    assert draft.read_text() == "udibo-oauth2==0.0.1"
    assert not _git(repo, "ls-files", "python/docs/draft.md")
    assert _git(repo, "show", ":python/README.md") == "udibo-oauth2==0.2.0 udibo-oauth2>=0.1"
    assert _git(repo, "show", ":python/docs/guides/api.md") == (
        'pip install "udibo-oauth2[fastapi]==0.2.0" other==0.0.3'
    )
    assert "udibo-oauth2==0.2.0" in (root / "skills/udibo-oauth2-python/SKILL.md").read_text()

    # Once tagged, the same history has nothing left to release.
    _git(repo, "commit", "-q", "-am", "chore(release): python/v0.2.0 [skip ci]")
    _git(repo, "tag", "python/v0.2.0")
    assert release.main(["HEAD"]) == 0
    assert capsys.readouterr().out == ""

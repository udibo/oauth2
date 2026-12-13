"""Plan an OAuth2 release in a clean checkout. Only CI publishes."""
from pathlib import Path
import json
import re
import subprocess


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def version(text):
    return re.search(r"<Version>([0-9]+\.[0-9]+\.[0-9]+)</Version>", text)[1]


def bump(previous, commits):
    major, minor, patch = map(int, previous.split("."))
    level = 0
    for message in commits:
        match = re.match(r"([a-z]+)(?:\(([^)]+)\))?(!?): ", message)
        if not match:
            continue
        kind, scope, breaking = match.groups()
        if breaking or re.search(r"(?m)^BREAKING[ -]CHANGE:", message):
            level = max(level, 3 if major else 2)
        elif kind == "feat":
            level = max(level, 2)
        elif kind in ("fix", "perf", "revert") or scope in ("deps", "deps-dev"):
            level = max(level, 1)
    return [None, f"{major}.{minor}.{patch+1}", f"{major}.{minor+1}.0", f"{major+1}.0.0"][level]


def update_skill(text, target):
    result, count = re.subn(r"(?m)^Package version: [0-9]+\.[0-9]+\.[0-9]+$", "Package version: " + target, text)
    if count != 1:
        raise ValueError("Expected one skill version")
    return result


def update_lock(text, target):
    """Move only project edges, preserving every registry pin and content hash."""
    data = json.loads(text)
    names = {"Udibo.OAuth2", "Udibo.OAuth2.Identity", "Udibo.OAuth2.AspNetCore",
             "Udibo.OAuth2.Testing", "Udibo.OAuth2.Cli"}
    for framework in data["dependencies"].values():
        for entry in framework.values():
            if entry["type"] == "Project":
                deps = entry.get("dependencies", {})
                for name in names.intersection(deps):
                    if framework[name.lower()]["type"] != "Project":
                        raise ValueError(f"Expected a local project for {name}")
                    deps[name] = f"[{target}, )"
    result = re.sub(r'("Udibo\.OAuth2(?:\.(?:Identity|AspNetCore|Testing|Cli))?": ")\[\d+\.\d+\.\d+, \)"',
                    lambda m: m[1] + f'[{target}, )"', text)
    if json.loads(result) != data:
        raise ValueError("Unexpected lock file format")
    return result


def plan():
    props = Path("Directory.Build.props")
    changelog = Path("CHANGELOG.md")
    current = version(props.read_text())
    notes = changelog.read_text()
    tags = git("tag", "--merged", "HEAD", "--list", "csharp/v*", "--sort=-version:refname")
    last = next((tag for tag in tags.splitlines() if re.fullmatch(r"csharp/v\d+\.\d+\.\d+", tag)), None)
    if last:
        prior = last.split("/v")[1]
        if current == prior:
            commits = git("log", "--format=%B%x00", last+"..HEAD", "--", "src", "icon.png", "adapters/tenant", "adapters/xunit",
                          "Directory.Build.props", "Directory.Packages.props", "NuGet.Config").split("\0")
            commits = [msg.strip() for msg in commits if msg.strip()]
            target = bump(current, commits)
            if not target:
                return
            bullets = "\n".join("- "+msg.splitlines()[0] for msg in commits)
            notes = notes.replace("# Changes\n", f"# Changes\n\n## {target}\n\n{bullets}\n", 1)
            changelog.write_text(notes)
            props.write_text(props.read_text().replace(f"<Version>{current}</Version>", f"<Version>{target}</Version>"))
            current = target
        elif tuple(map(int,current.split("."))) <= tuple(map(int,prior.split("."))):
            raise ValueError("Version must increase")
    for name in git("ls-files", "--", "*/packages.lock.json").splitlines():
        lock = Path(name)
        lock.write_text(update_lock(lock.read_text(), current))
    skill = Path("skills/udibo-oauth2-csharp/SKILL.md")
    skill.write_text(update_skill(skill.read_text(), current))
    marker = f"\n## {current}\n"
    section = notes.partition(marker)[2].split("\n## ")[0].strip()
    if not section:
        raise ValueError("Missing changelog section")
    Path("artifacts").mkdir(exist_ok=True)
    Path("artifacts/notes.md").write_text(section)
    print(f"csharp/v{current}")


if __name__ == "__main__":
    plan()

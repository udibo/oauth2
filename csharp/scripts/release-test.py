from release import bump

for message, expected in [
    ("docs: guide", None), ("fix(csharp): headers", "0.2.4"),
    ("perf: parsing", "0.2.4"), ("revert: change", "0.2.4"),
    ("chore(deps): update", "0.2.4"), ("feat(csharp): add", "0.3.0"),
    ("fix!: remove", "0.3.0"), ("fix: change\n\nBREAKING CHANGE: removed", "0.3.0")
]:
    assert bump("0.2.3", [message]) == expected
assert bump("1.0.0", ["feat!: change"]) == "2.0.0"

import json
import re
from pathlib import Path
from release import update_skill, version

skill = Path("skills/udibo-oauth2-csharp/SKILL.md")
pin = version(Path("Directory.Build.props").read_text())
assert skill.read_text() == update_skill(skill.read_text(), pin)
assert "Package version: 0.2.1" in update_skill(skill.read_text(), "0.2.1")
for page in [skill, Path("llms.txt"), *Path("docs").rglob("*.md")]:
    for link in re.findall(r"\]\(([^)]+)\)", page.read_text()):
        if not link.startswith("https://"):
            assert (page.parent / link.split("#")[0]).is_file(), (page, link)
# The clean consumer executes the root README. Keep the NuGet example in sync.
def discovery_example(readme):
    return re.findall(r"^```csharp\n(.+?)^```$", readme.read_text(), re.M | re.S)[0]


assert discovery_example(Path("src/Udibo.OAuth2/README.md")) == discovery_example(Path("README.md"))
manifest = json.loads(Path("../docs/languages.json").read_text())
for guide in ["index", *manifest["guides"]]:
    assert f"](docs/{guide}.md)" in Path("llms.txt").read_text(), guide
for name in ["sign-in", "check-permissions"]:
    assert Path("docs/guides/use-udibo.md").read_text().count(f"<!-- sample: {name} -->\n```csharp") == 1

from release import git, update_lock

locks = git("ls-files", "--", "*/packages.lock.json").splitlines()
assert "tests/packages.lock.json" in locks
for name in locks:
    original = Path(name).read_text()
    assert update_lock(original, pin) == original, name
    moved = update_lock(original, "0.99.99")
    assert update_lock(moved, pin) == original
    if name == "tests/packages.lock.json":
        assert moved != original and '"Udibo.HttpError": "[0.99.99, )"' not in moved

from release import docs_at_version

assert docs_at_version(
    'dotnet add package Udibo.OAuth2.Testing --version 0.1.0\n'
    '#:package Udibo.OAuth2@0.0.1\n<PackageReference Include="Udibo.OAuth2" Version="0.1.0" />\n'
    'Other@0.1.0 Udibo.OAuth2@0.1.0-preview',
    '0.4.1',
) == (
    'dotnet add package Udibo.OAuth2.Testing --version 0.4.1\n'
    '#:package Udibo.OAuth2@0.4.1\n<PackageReference Include="Udibo.OAuth2" Version="0.4.1" />\n'
    'Other@0.1.0 Udibo.OAuth2@0.1.0-preview'
)

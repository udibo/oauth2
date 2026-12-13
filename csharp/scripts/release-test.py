from release import bump

for message, expected in [
    ("docs: guide", None), ("fix(csharp): headers", "0.2.4"),
    ("perf: parsing", "0.2.4"), ("revert: change", "0.2.4"),
    ("chore(deps): update", "0.2.4"), ("feat(csharp): add", "0.3.0"),
    ("fix!: remove", "0.3.0"), ("fix: change\n\nBREAKING CHANGE: removed", "0.3.0")
]:
    assert bump("0.2.3", [message]) == expected
assert bump("1.0.0", ["feat!: change"]) == "2.0.0"

from pathlib import Path
import re
from release import version

current = version(Path("Directory.Build.props").read_text())
skill = Path("skills/udibo-oauth2-csharp/SKILL.md")
text = skill.read_text()
assert f'version: "{current}"' in text
assert f'targets: "Udibo.OAuth2@{current}"' in text
links = re.findall(r'\]\(([^)]+)\)', text)
assert links
for link in links:
    assert (skill.parent / link.split("#")[0]).is_file(), link

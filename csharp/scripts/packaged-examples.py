"""Build isolated example projects from the local distribution and audited dependencies."""
import json
from pathlib import Path
import shutil
import sys
import xml.etree.ElementTree as ET

root, dest = map(Path, sys.argv[1:])
examples = root / "examples"
dest.mkdir()
shutil.copy(root / "global.json", dest)
shutil.copy(root / "Directory.Build.props", dest)
shutil.copy(examples / "Smoke.cs", dest)
shutil.copy(examples / "GuideAccounts.cs", dest)
versions = ET.parse(root / "Directory.Packages.props")
versions_by_id = {item.get("Include"): item.get("Version") for item in versions.iter("PackageVersion")}
version = ET.parse(root / "Directory.Build.props").findtext(".//Version")
for path in sorted(examples.glob("*/*.csproj")):
    directory = dest / path.parent.name
    directory.mkdir()
    project = ET.parse(path)
    for item in project.iter("PackageReference"):
        item.set("Version", versions_by_id[item.get("Include")])
    for item in project.iter("ProjectReference"):
        name = Path(item.get("Include")).stem
        item.tag = "PackageReference"
        item.set("Include", name)
        item.set("Version", version)
    project.write(directory / path.name)
    shutil.copy(path.with_name("Program.cs"), directory)
    for packages in json.loads(path.with_name("packages.lock.json").read_text())["dependencies"].values():
        for name, info in packages.items():
            if info["type"] == "Project":
                continue
            package = name.lower()
            resolved = info["resolved"]
            archive = root / ".packages" / package / resolved / f"{package}.{resolved}.nupkg"
            shutil.copy(archive, root / "artifacts")

"""Refuse runtime packages outside the shared licence allowlist."""
from pathlib import Path
import json
import tomllib
import xml.etree.ElementTree as ET

allowed = tomllib.loads(Path("../rust/deny.toml").read_text())["licenses"]["allow"]
seen = set()
for lock in [*Path("src").glob("*/packages.lock.json"), *Path("examples").glob("*/packages.lock.json")]:
    for target in json.loads(lock.read_text())["dependencies"].values():
        for name, item in target.items():
            if item["type"] == "Project" or name in {"Microsoft.CodeAnalysis.PublicApiAnalyzers", "Microsoft.NET.ILLink.Tasks"}:
                continue
            path = Path(".packages") / name.lower() / item["resolved"] / (name.lower() + ".nuspec")
            if path in seen:
                continue
            seen.add(path)
            license_node = ET.parse(path).find(".//{*}license")
            if license_node is None or license_node.get("type") != "expression" or license_node.text not in allowed:
                raise ValueError(f"Review licence for {path}")
            print(name, item["resolved"], license_node.text)
if not seen:
    raise ValueError("No runtime packages checked")

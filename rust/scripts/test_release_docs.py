import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from release_docs import docs_at_version, prepare


class ReleaseDocs(unittest.TestCase):
    def test_cargo_pins(self):
        sample = """udibo-oauth2 = "0.8"
udibo-oauth2-testing = { version = "=0.8.1", features = ["tenant"] }
tokio = { version = "0.8" }
other-udibo-oauth2 = "0.8"
"""
        self.assertEqual(
            docs_at_version(sample, "0.9.2"),
            sample.replace('"0.8"', '"0.9"', 1).replace("=0.8.1", "=0.9.2"),
        )

    def test_prepare_uses_workspace_version_for_skill_and_tracked_docs(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            (root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.10.1"')
            skill = root / "crates/udibo-oauth2/skills/udibo-oauth2-rust/SKILL.md"
            skill.parent.mkdir(parents=True)
            skill.write_text(
                '  version: "0.9.0"\n  targets: "udibo-oauth2@0.9.0"\nudibo-oauth2 = { version = "=0.9.0" }'
            )
            docs = [
                "README.md",
                "crates/udibo-oauth2/README.md",
                "docs/guides/example.md",
            ]
            for name in docs + ["docs/draft.md"]:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('udibo-oauth2 = "0.9"')
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "add", "--", *docs], cwd=root, check=True)
            prepare(root)
            self.assertEqual(skill.read_text().count("0.10.1"), 3)
            for name in docs:
                self.assertEqual((root / name).read_text(), 'udibo-oauth2 = "0.10"')
            self.assertEqual(
                (root / "docs/draft.md").read_text(), 'udibo-oauth2 = "0.9"'
            )

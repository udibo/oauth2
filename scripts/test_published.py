"""Offline checks for the published example runner."""

import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from published import Consumer, check_nuget, check_rust_version


class RunnerTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.consumer = Consumer("go", self.root)
        self.consumer.docs = self.root

    def test_ambiguous_selection_does_not_silently_test_the_wrong_example(self):
        page = self.root / "guide.md"
        page.write_text(
            "```rust,no_run\nfn example() {}\n```\n```rust\nfn example() {}\n```\n"
        )
        with self.assertRaisesRegex(ValueError, "found 2"):
            self.consumer.block(page.name, "rust", "example")
        self.assertIn("guide.md", self.consumer.sample)

    def test_warnings_do_not_change_package_versions(self):
        version = self.consumer.run(
            sys.executable,
            "-c",
            "import sys; print('warning', file=sys.stderr); print('0.1.2')",
        )
        self.assertEqual(version.strip(), "0.1.2")

    def test_nuget_requires_current_core_even_with_current_testing_package(self):
        (self.root / "obj").mkdir()
        assets = self.root / "obj/project.assets.json"
        assets.write_text(
            json.dumps(
                {
                    "libraries": {
                        "Udibo.OAuth2/0.2.3": {},
                        "Udibo.OAuth2.Testing/0.3.0": {},
                    }
                }
            )
        )
        with self.assertRaisesRegex(ValueError, "0.2.3"):
            check_nuget(self.root, "0.3.0")
        check_nuget(self.root, "0.2.3")

    def test_rust_version_is_not_a_prefix_match(self):
        consumer = Mock()
        consumer.run.return_value = "udibo-oauth2 v0.9.10\n"
        with self.assertRaisesRegex(ValueError, "expected udibo-oauth2"):
            check_rust_version(consumer, "0.9.1")
        check_rust_version(consumer, "0.9.10")

    def test_successful_program_with_wrong_output_fails(self):
        with self.assertRaisesRegex(RuntimeError, "200 403"):
            self.consumer.run(
                sys.executable, "-c", "print('200 403')", expect="200 401"
            )


if __name__ == "__main__":
    unittest.main()

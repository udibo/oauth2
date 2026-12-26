"""Offline checks for the published example runner."""

import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from published import (
    CHECKS,
    DOWNLOAD,
    Consumer,
    check,
    check_nuget,
    check_rust_version,
    sample_from_error,
)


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

    @patch("published.time.sleep")
    def test_download_retries_once_in_a_new_project(self, sleep):
        projects = []

        def fail(c):
            projects.append(c.cwd)
            c.version = "1.2.3"
            c.sample = "README.md block 1"
            c.run(
                sys.executable,
                "-c",
                "raise SystemExit('download failed: private details')",
            )

        report = self.root / "failure.json"
        with patch.dict(CHECKS, go=fail), self.assertRaises(SystemExit):
            check("go", report)
        self.assertEqual(len(set(projects)), 2)
        sleep.assert_called_once()
        self.assertEqual(
            json.loads(report.read_text()),
            {"version": "1.2.3", "sample": "README.md block 1"},
        )

    @patch("published.time.sleep")
    def test_recovered_metadata_fetch_has_no_failure(self, sleep):
        report = self.root / "failure.json"
        fetch = Mock(side_effect=[TimeoutError(), None])
        with patch.dict(CHECKS, go=fetch):
            check("go", report)
        self.assertEqual(fetch.call_count, 2)
        self.assertFalse(report.exists())

    def test_registry_errors_only(self):
        for diagnostic in (
            'go: github.com/udibo/oauth2/go/oauthtest@latest: no matching versions for query "latest"',
            "go: github.com/udibo/oauth2/go@v0.24.0: invalid version: unknown revision go/v0.24.0",
            "npm error code E404",
            "failed to download from registry",
            "NU1301",
            "Could not GET https://repo.maven.apache.org",
        ):
            self.assertRegex(diagnostic, DOWNLOAD)
        for diagnostic in (
            "Downloaded a dependency\ncompiler error",
            "go: downloading example.com/pkg\nundefined: app",
            "panic at .cargo/registry/src/library.rs",
            "localhost timed out",
            "GET /notes 401 Unauthorized",
            "GET http://127.0.0.1:3100/: connection refused",
            "https://issuer.example returned 405 Method Not Allowed",
        ):
            self.assertNotRegex(diagnostic, DOWNLOAD)

    def test_batch_label(self):
        self.assertEqual(
            sample_from_error(
                "Rust guides", "test src/lib.rs - example (line 12) ... FAILED"
            ),
            "example (line 12)",
        )
        self.assertEqual(
            sample_from_error("guide checks", "guides/sign-in-3.ts(2,1): error"),
            "sign-in-3.ts",
        )
        self.assertEqual(
            sample_from_error(
                "C# guide checks", "api.md block 1\napi.md block 2\nfailed"
            ),
            "api.md block 2",
        )

    def test_application_failure_is_not_retried(self):
        sample = Mock(side_effect=ValueError("wrong status"))
        with patch.dict(CHECKS, go=sample), self.assertRaises(SystemExit):
            check("go")
        sample.assert_called_once()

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

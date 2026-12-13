import unittest
from release import Commit, finalize_prepared, shipped, plan, with_entry
from datetime import UTC, datetime


class Planner(unittest.TestCase):
    def test_initial_heading(self):
        body = "# Changes\n\n## 0.1.0 (unreleased)\n\n- Initial version.\n"
        initial = plan((0, 0, 0), (0, 1, 0), [], body)
        when = datetime(2026, 12, 13, tzinfo=UTC)
        dated = finalize_prepared(body, initial, when)
        self.assertEqual(dated, body.replace("unreleased", "2026-12-13"))
        self.assertEqual(finalize_prepared(dated, initial, when), dated)

    def test_adapter(self):
        self.assertTrue(shipped("php/examples/resource.php"))
        self.assertTrue(shipped("php/docs/quickstart.md"))
        self.assertTrue(shipped("php/resources/public-suffix.json"))
        for path in ("examples/routes.php", "src/ResourceMiddleware.php", "composer.json", "README.md", "LICENSE"):
            self.assertTrue(shipped("php/laravel/" + path))
            self.assertTrue(shipped("php/symfony/" + path))
        self.assertFalse(shipped("php/laravel/tests/LaravelTest.php"))

    def test_versions(self):
        last = (0, 1, 0)
        for subject, version in [
            ("feat(php): new", (0, 2, 0)),
            ("fix!: breaking", (0, 2, 0)),
            ("chore(deps): update", (0, 1, 1)),
            ("perf: faster", (0, 1, 1)),
            ("revert: restore", (0, 1, 1)),
            ("fix: defect", (0, 1, 1)),
        ]:
            change = Commit("abc", subject, ("php/src/HttpError.php",))
            result = plan(last, last, [change], "")
            self.assertEqual(result.version, version)
            entry = with_entry("", result, datetime.now(UTC))
            self.assertEqual(plan(last, version, [], entry).notes, result.notes)
        binary = Commit("abc", "fix(php): command", ("php/bin/udibo-oauth2",))
        self.assertEqual(plan(last, last, [binary], "").version, (0, 1, 1))
        schema = Commit("abc", "fix(php): table", ("php/schema/windows.sql",))
        self.assertEqual(plan(last, last, [schema], "").version, (0, 1, 1))
        test = Commit("abc", "feat: unrelated", ("php/tests/Test.php",))
        self.assertIsNone(plan(last, last, [test], ""))
        self.assertTrue(plan((0, 0, 0), last, [], "## 0.1.0 (initial)\nFirst").prepared)

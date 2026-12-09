"""Unit tests for the community automation and issue publisher (no network)."""

import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import community_automation as ca  # noqa: E402
import publish_issues as pi  # noqa: E402


class AssignmentTests(unittest.TestCase):
    def test_commands_and_phrases(self):
        for text in ("/assign", "please /assign", "/claim.", "I'd like to work on this", "Can I take this?",
                     "please assign this to me", "assign me"):
            self.assertTrue(ca.wants_issue_assignment(text), text)

    def test_non_requests(self):
        for text in ("", "Nice idea", "please don't assign me", "unassign me", "this is already assigned",
                     "the /assignment page is broken"):
            self.assertFalse(ca.wants_issue_assignment(text), text)


class LinkedIssueTests(unittest.TestCase):
    def test_keywords_and_title(self):
        body = "Closes #15\nfixes: #7\nResolves https://github.com/a/b/issues/9"
        self.assertEqual(ca.extract_linked_issue_numbers(body, "fix: thing (#3)"), [15, 7, 9, 3])

    def test_template_placeholder_ignored(self):
        body = "## Related Issue\n\nCloses #<!-- Issue number -->\n<!-- Closes #99 -->"
        self.assertEqual(ca.extract_linked_issue_numbers(body), [])

    def test_meaningful_length_strips_comments(self):
        self.assertEqual(ca.meaningful_body_length("<!-- long template comment -->  hi "), 2)


class LabelAndPathTests(unittest.TestCase):
    def test_level(self):
        self.assertEqual(ca.infer_level_label({"labels": [{"name": "wocs"}, {"name": "Level 2"}]}), "level 2")
        self.assertIsNone(ca.infer_level_label({"labels": [{"name": "bug"}]}))
        self.assertIsNone(ca.infer_level_label(None))

    def test_protected_paths(self):
        paths = [".github/workflows/ci.yml", "app.py", "LICENSE", "docs/LICENSE", ".github/scripts/x.py"]
        self.assertEqual(ca.protected_paths_touched(paths), [".github/workflows/ci.yml", "LICENSE", ".github/scripts/x.py"])

    def test_bots(self):
        self.assertTrue(ca.is_bot_user("dependabot[bot]"))
        self.assertTrue(ca.is_bot_user("someone", "Bot"))
        self.assertFalse(ca.is_bot_user("Aadithya-kl"))


class CiTests(unittest.TestCase):
    REQ = ("check (3.10)", "check (3.13)")

    def run_(self, name, status="completed", conclusion="success"):
        return {"name": name, "status": status, "conclusion": conclusion}

    def test_pass_ignores_advisory(self):
        runs = [self.run_("check (3.10)"), self.run_("check (3.13)"), self.run_("Netlify deploy", conclusion="failure")]
        self.assertEqual(ca.evaluate_ci_checks(runs, self.REQ)[0], "pass")

    def test_pending_when_missing_or_running(self):
        self.assertEqual(ca.evaluate_ci_checks([self.run_("check (3.10)")], self.REQ)[0], "pending")
        runs = [self.run_("check (3.10)"), self.run_("check (3.13)", status="in_progress", conclusion=None)]
        self.assertEqual(ca.evaluate_ci_checks(runs, self.REQ)[0], "pending")

    def test_fail(self):
        runs = [self.run_("check (3.10)", conclusion="failure"), self.run_("check (3.13)", status="queued", conclusion=None)]
        self.assertEqual(ca.evaluate_ci_checks(runs, self.REQ)[0], "fail")


class PublisherTests(unittest.TestCase):
    def test_parse(self):
        title, labels, body = pi.parse_queue_file(
            "---\ntitle: \"Add health check\"\nlabels: [wocs, level 1, good first issue]\n---\n### Description\nx\n")
        self.assertEqual(title, "Add health check")
        self.assertEqual(labels, ["wocs", "level 1", "good first issue"])
        self.assertEqual(body, "### Description\nx\n")

    def test_parse_errors(self):
        for text in ("no header", "---\nlabels: [a]\n---\nbody", "---\ntitle: t\n---\n   "):
            with self.assertRaises(ValueError):
                pi.parse_queue_file(text)

    def test_published_state(self):
        issues = [
            {"title": "A", "body": "x <!-- issue-queue:01-a.md -->", "createdAt": "2026-11-20T09:00:00Z"},
            {"title": "B", "body": "x <!-- issue-queue:02-b.md -->", "createdAt": "2026-11-23T09:00:00Z"},
            {"title": "Reminder", "body": pi.EMPTY_QUEUE_MARKER, "createdAt": "2026-11-27T09:00:00Z"},
            {"title": "Manual", "body": "", "createdAt": "2026-11-28T09:00:00Z"},
        ]
        names, latest, titles = pi.published_state(issues)
        self.assertEqual(names, {"01-a.md", "02-b.md"})
        self.assertEqual(latest, datetime(2026, 11, 23, 9, tzinfo=timezone.utc))
        self.assertIn("manual", titles)

    def test_is_due(self):
        last = datetime(2026, 11, 23, 9, 5, tzinfo=timezone.utc)
        self.assertTrue(pi.is_due(None, last))
        self.assertFalse(pi.is_due(last, last + timedelta(days=2)))
        self.assertTrue(pi.is_due(last, last + timedelta(days=3) - timedelta(minutes=10)))

    def test_queue_files_order_and_skips(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("02-b.md", "01-a.md", "_draft.md", "README.md", "notes.txt"):
                Path(tmp, name).write_text("x", encoding="utf-8")
            self.assertEqual([p.name for p in pi.queue_files(Path(tmp))], ["01-a.md", "02-b.md"])


if __name__ == "__main__":
    unittest.main()

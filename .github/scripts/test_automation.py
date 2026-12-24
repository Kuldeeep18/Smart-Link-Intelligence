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

    def test_label_check_failure_waits_as_pending(self):
        runs = [
            self.run_("check (3.10)"),
            self.run_("check (3.13)"),
            self.run_("WOCS Pre-Merge Label Check", conclusion="failure"),
        ]
        self.assertEqual(ca.evaluate_ci_checks(runs, self.REQ)[0], "pending")


class SwitchAssignmentTests(unittest.TestCase):
    class _FakeClient:
        def __init__(self, issues, open_assigned=None, open_prs=None):
            self.owner = "kuldeeep18"
            self.issues = issues
            self.open_assigned = open_assigned or {}
            self.open_prs = open_prs or []
            self.comments_by_issue = {}
            self.assigned = []
            self.unassigned = []
            self.posted = []

        def get_issue(self, number):
            return self.issues.get(number)

        def get_comments(self, number):
            return self.comments_by_issue.get(number, [])

        def get_open_assigned_issues(self, username):
            return self.open_assigned.get(username.lower(), [])

        def get_open_prs(self):
            return self.open_prs

        def is_contributor(self, username):
            return True

        def assign(self, number, username):
            self.assigned.append((number, username))

        def unassign(self, number, username):
            self.unassigned.append((number, username))

        def comment(self, number, body):
            self.posted.append((number, body))
            self.comments_by_issue.setdefault(number, []).append({"body": body})

    def test_switches_when_previous_issue_has_no_open_pr(self):
        client = self._FakeClient(
            issues={
                10: {"number": 10, "state": "open", "labels": [{"name": "wocs"}], "assignees": [{"login": "alice"}]},
                11: {"number": 11, "state": "open", "labels": [{"name": "wocs"}], "assignees": []},
            },
            open_assigned={"alice": [{"number": 10}]},
        )
        ca.handle_issue_comment(client, 11, "alice", "User", "/assign")
        self.assertEqual(client.unassigned, [(10, "alice")])
        self.assertEqual(client.assigned, [(11, "alice")])
        self.assertTrue(any(n == 10 and "cancelled" in body for n, body in client.posted))
        self.assertTrue(any(n == 11 and "#10" in body and "**assigned**" in body for n, body in client.posted))

    def test_keeps_previous_issue_when_open_pr_exists(self):
        client = self._FakeClient(
            issues={
                10: {"number": 10, "state": "open", "labels": [{"name": "wocs"}], "assignees": [{"login": "alice"}]},
                11: {"number": 11, "state": "open", "labels": [{"name": "wocs"}], "assignees": []},
            },
            open_assigned={"alice": [{"number": 10}]},
            open_prs=[{"number": 99, "title": "fix: ten", "author": {"login": "alice"}, "body": "Closes #10"}],
        )
        ca.handle_issue_comment(client, 11, "alice", "User", "/assign")
        self.assertEqual(client.unassigned, [])
        self.assertEqual(client.assigned, [])
        self.assertIn("active PR", client.posted[0][1])

    def test_already_assigned_target_does_not_cancel_previous(self):
        client = self._FakeClient(
            issues={
                10: {"number": 10, "state": "open", "labels": [{"name": "wocs"}], "assignees": [{"login": "alice"}]},
                11: {"number": 11, "state": "open", "labels": [{"name": "wocs"}], "assignees": [{"login": "bob"}]},
            },
            open_assigned={"alice": [{"number": 10}]},
        )
        ca.handle_issue_comment(client, 11, "alice", "User", "/assign")
        self.assertEqual(client.unassigned, [])
        self.assertEqual(client.assigned, [])


class AutoMergeDisabledTests(unittest.TestCase):
    class _FakePrClient:
        def __init__(self):
            self.owner = "kuldeeep18"
            self.dry_run = False
            self.posted = []
            self.merged = []
            self.labeled = []
            self.comments = {}

        def get_comments(self, number):
            return self.comments.get(number, [])

        def get_issue(self, number):
            return {
                "number": 10,
                "state": "open",
                "labels": [{"name": "wocs"}, {"name": "level 2"}],
                "assignees": [{"login": "alice"}],
            }

        def get_check_runs(self, sha):
            return [
                {"name": "check (3.10)", "status": "completed", "conclusion": "success"},
                {"name": "check (3.13)", "status": "completed", "conclusion": "success"},
            ]

        def merged_today_count(self, username, utc_day):
            return 0

        def comment(self, number, body):
            self.posted.append((number, body))
            self.comments.setdefault(number, []).append({"body": body})

        def add_labels(self, number, labels):
            self.labeled.append((number, labels))

        def merge(self, number, head_sha):
            self.merged.append((number, head_sha))

    def test_auto_merge_disabled_by_default(self):
        self.assertFalse(ca.AUTO_MERGE_ENABLED)
        client = self._FakePrClient()
        pr = {
            "number": 200,
            "title": "fix: ten",
            "author": {"login": "alice", "is_bot": False},
            "body": "Closes #10\n\nFixed issue ten cleanly with tests included.",
            "state": "OPEN",
            "createdAt": "2026-12-24T00:00:00Z",
            "isDraft": False,
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
            "labels": [],
            "headRefOid": "deadbeef123456",
            "baseRefName": "dev",
            "files": [{"path": "routes/links.py"}],
        }
        self.assertFalse(ca.evaluate_pr(client, pr, {}, "2026-12-24"))
        self.assertEqual(client.merged, [])
        self.assertEqual(client.labeled, [])
        self.assertTrue(any("ready-for-review" in body for n, body in client.posted if n == 200))
        self.assertFalse(ca.evaluate_pr(client, pr, {}, "2026-12-24"))
        self.assertEqual(sum(1 for n, body in client.posted if n == 200 and "ready-for-review" in body), 1)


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

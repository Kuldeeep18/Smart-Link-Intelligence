"""Regression tests for shared password-strength rules (issue #12).

Signup always enforced the strength rules; Settings accepted any
non-empty new password. Both paths must now reject weak passwords with
the same messages, and a rejected Settings change must not touch the
stored hash (or the email submitted alongside it).
"""

import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import admin_panel
import app as app_module
import database
import utils
from werkzeug.security import check_password_hash, generate_password_hash

CURRENT = "Curr3nt!pass"
STRONG = "Str0ng!pass"


class ValidatePasswordStrengthTests(unittest.TestCase):
    def test_strong_password_has_no_errors(self):
        self.assertEqual(utils.validate_password_strength(STRONG), [])

    def test_exactly_eight_chars_can_pass(self):
        self.assertEqual(utils.validate_password_strength("Abcdef1!"), [])

    def test_each_missing_rule_reports_its_signup_message(self):
        cases = {
            "Ab1!": ["Password must be at least 8 characters long"],
            "abcdef1!": ["Password must contain at least one uppercase letter"],
            "ABCDEF1!": ["Password must contain at least one lowercase letter"],
            "Abcdefg!": ["Password must contain at least one number"],
            "Abcdef12": ["Password must contain at least one special character"],
        }
        for password, expected in cases.items():
            with self.subTest(password=password):
                self.assertEqual(utils.validate_password_strength(password), expected)

    def test_weak_password_reports_every_broken_rule_in_order(self):
        self.assertEqual(
            utils.validate_password_strength("abc"),
            [
                "Password must be at least 8 characters long",
                "Password must contain at least one uppercase letter",
                "Password must contain at least one number",
                "Password must contain at least one special character",
            ],
        )

    def test_empty_and_none_are_required_errors(self):
        for password in ("", None):
            with self.subTest(password=password):
                self.assertEqual(
                    utils.validate_password_strength(password),
                    ["Password is required"],
                )

    def test_non_ascii_uppercase_does_not_count(self):
        # Signup has always used [A-Z]; keep that exact behaviour.
        self.assertEqual(
            utils.validate_password_strength("Äbcdef1!"),
            ["Password must contain at least one uppercase letter"],
        )


class SettingsPasswordChangeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "test.db")
        patchers = [
            patch.object(database, "DATABASE", self.db_path),
            patch.object(admin_panel, "DATABASE", self.db_path),
            patch.object(app_module, "DATABASE", self.db_path),
        ]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("alice", "alice@example.com", generate_password_hash(CURRENT)),
        )
        conn.commit()
        conn.close()
        self.client = self.flask_app.test_client()
        with self.client.session_transaction() as session:
            session["uid"] = 1

    def _stored(self):
        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT email, password_hash FROM users WHERE id = 1"
        ).fetchone()
        conn.close()
        return row

    def _post(self, **form):
        return self.client.post("/settings/update", data=form, follow_redirects=True)

    def test_weak_new_password_rejected_and_hash_unchanged(self):
        before = self._stored()
        response = self._post(
            email="new@example.com",
            current_password=CURRENT,
            new_password="weak",
            confirm_new_password="weak",
        )
        self.assertIn(b"Password must be at least 8 characters long", response.data)
        # Neither the hash nor the email from the same submit may change.
        self.assertEqual(self._stored(), before)

    def test_strong_new_password_is_saved(self):
        response = self._post(
            current_password=CURRENT,
            new_password=STRONG,
            confirm_new_password=STRONG,
        )
        self.assertIn(b"Password updated successfully", response.data)
        self.assertTrue(check_password_hash(self._stored()[1], STRONG))

    def test_mismatched_confirmation_rejected(self):
        before = self._stored()
        response = self._post(
            current_password=CURRENT,
            new_password=STRONG,
            confirm_new_password=STRONG + "x",
        )
        self.assertIn(b"Passwords do not match", response.data)
        self.assertEqual(self._stored(), before)

    def test_new_password_without_current_is_rejected(self):
        before = self._stored()
        response = self._post(new_password=STRONG, confirm_new_password=STRONG)
        self.assertIn(b"Current password is required", response.data)
        self.assertEqual(self._stored(), before)

    def test_wrong_current_password_still_rejected(self):
        before = self._stored()
        response = self._post(
            current_password="Wr0ng!pass",
            new_password=STRONG,
            confirm_new_password=STRONG,
        )
        self.assertIn(b"Current password is incorrect", response.data)
        self.assertEqual(self._stored(), before)

    def test_blank_new_password_keeps_current_one(self):
        before = self._stored()
        self._post(email="alice2@example.com", current_password="", new_password="")
        email, password_hash = self._stored()
        self.assertEqual(email, "alice2@example.com")
        self.assertEqual(password_hash, before[1])


if __name__ == "__main__":
    unittest.main()

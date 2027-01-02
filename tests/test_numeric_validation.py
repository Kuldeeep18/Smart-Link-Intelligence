"""Unit and route tests for numeric bounds and ValueError validation (#58)."""

import hashlib
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1, dklen
    )

import admin_panel
import app as app_module
import config
import database


class NumericValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"

        p1 = patch.object(database, "DATABASE", self.db_path)
        p2 = patch.object(admin_panel, "DATABASE", self.db_path)
        p3 = patch.object(config, "DATABASE", self.db_path)
        p4 = patch.object(app_module, "DATABASE", self.db_path)
        for p in (p1, p2, p3, p4):
            p.start()
            self.addCleanup(p.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("alice", "alice@example.com", "hash"),
        )
        self.user_id = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        conn.commit()
        conn.close()

    def _login_user(self):
        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
            sess["username"] = "alice"

    def _login_admin(self):
        with self.client.session_transaction() as sess:
            sess[admin_panel.ADMIN_SESSION_KEY] = True

    def test_behavior_rule_create_rejects_blank_name_non_numeric_and_non_positive(self):
        self._login_user()
        cases = [
            {"rule_name": "   ", "returning_window_hours": "48", "interested_threshold": "2", "engaged_threshold": "3"},
            {"rule_name": "r1", "returning_window_hours": "abc", "interested_threshold": "2", "engaged_threshold": "3"},
            {"rule_name": "r1", "returning_window_hours": "0", "interested_threshold": "2", "engaged_threshold": "3"},
            {"rule_name": "r1", "returning_window_hours": "48", "interested_threshold": "-1", "engaged_threshold": "3"},
        ]
        for form in cases:
            resp = self.client.post("/behavior-rules/create", data=form)
            self.assertEqual(resp.status_code, 302)

        conn = sqlite3.connect(self.db_path)
        count = conn.execute("SELECT COUNT(*) FROM behavior_rules WHERE user_id = ?", (self.user_id,)).fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

    def test_behavior_rule_update_rejects_non_numeric_and_non_positive(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO behavior_rules (user_id, rule_name, returning_window_hours, interested_threshold, engaged_threshold) VALUES (?, ?, ?, ?, ?)",
            (self.user_id, "orig", 48, 2, 3),
        )
        rule_id = conn.execute("SELECT id FROM behavior_rules WHERE user_id = ?", (self.user_id,)).fetchone()[0]
        conn.commit()
        conn.close()

        self._login_user()
        resp = self.client.post(
            f"/behavior-rules/update/{rule_id}",
            data={"rule_name": "orig", "returning_window_hours": "xyz", "interested_threshold": "2", "engaged_threshold": "3"},
        )
        self.assertEqual(resp.status_code, 302)

        resp2 = self.client.post(
            f"/behavior-rules/update/{rule_id}",
            data={"rule_name": "orig", "returning_window_hours": "-5", "interested_threshold": "2", "engaged_threshold": "3"},
        )
        self.assertEqual(resp2.status_code, 302)

        conn = sqlite3.connect(self.db_path)
        hours = conn.execute("SELECT returning_window_hours FROM behavior_rules WHERE id = ?", (rule_id,)).fetchone()[0]
        conn.close()
        self.assertEqual(hours, 48)

    def test_admin_parse_helpers_and_routes_handle_invalid_numbers(self):
        self.assertEqual(admin_panel._parse_positive_int("abc", 30), 30)
        self.assertEqual(admin_panel._parse_positive_int("-5", 30), 1)
        self.assertEqual(admin_panel._parse_positive_int("7", 30), 7)

        self.assertIsNone(admin_panel._parse_grid_position("abc"))
        self.assertIsNone(admin_panel._parse_grid_position("0"))
        self.assertIsNone(admin_panel._parse_grid_position("4"))
        self.assertEqual(admin_panel._parse_grid_position("2"), 2)

        self._login_admin()
        self.assertEqual(self.client.get("/admin/analytics?days=notanint").status_code, 200)
        self.assertEqual(self.client.get("/admin/analytics?days=-10").status_code, 200)
        self.assertEqual(self.client.get("/admin/activity?page=notanint").status_code, 200)
        self.assertEqual(self.client.get("/admin/activity?page=0").status_code, 200)
        self.assertEqual(
            self.client.post(
                "/admin/ads/create",
                data={"title": "Ad", "description": "Desc", "cta_text": "Go", "cta_url": "https://example.com", "grid_position": "99"},
            ).status_code,
            200,
        )

    def test_behavior_rule_upper_bounds(self):
        self._login_user()
        valid = {
            "rule_name": "x" * 100,
            "returning_window_hours": "168",
            "interested_threshold": "100",
            "engaged_threshold": "500",
        }
        self.client.post("/behavior-rules/create", data=valid)
        conn = sqlite3.connect(self.db_path)
        self.addCleanup(conn.close)
        query = ("SELECT id, rule_name, returning_window_hours, interested_threshold, "
                 "engaged_threshold FROM behavior_rules WHERE user_id = ?")
        original = conn.execute(query, (self.user_id,)).fetchall()
        self.assertEqual([row[1:] for row in original], [("x" * 100, 168, 100, 500)])
        rule_id = original[0][0]
        for action in ("create", f"update/{rule_id}"):
            for field, value in (
                ("rule_name", "x" * 101),
                ("returning_window_hours", "169"),
                ("interested_threshold", "101"),
                ("engaged_threshold", "501"),
            ):
                with self.subTest(action=action, field=field):
                    with self.client.session_transaction() as sess:
                        sess.pop("_flashes", None)
                    response = self.client.post(f"/behavior-rules/{action}", data={**valid, field: value})
                    self.assertEqual(response.status_code, 302)
                    with self.client.session_transaction() as sess:
                        self.assertTrue(any(category == "danger" and text for category, text in sess.get("_flashes", [])))
                    self.assertEqual(conn.execute(query, (self.user_id,)).fetchall(), original)

    def test_admin_routes_handle_oversized_numbers(self):
        self._login_admin()
        for path in (
            "/admin/analytics?days=999999999",
            "/admin/users?page=999999999999999999999",
            "/admin/users?search=alice&page=999999999999999999999",
            "/admin/activity?page=999999999999999999999",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

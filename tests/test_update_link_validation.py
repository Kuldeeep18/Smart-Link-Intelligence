"""Regression tests for JSON and field validation in /update-link (#86)."""

import hashlib
import json
import sqlite3
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import patch

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1, dklen
    )

import admin_panel
import app as app_module
import config
import database
from utils import utcnow


class UpdateLinkValidationTests(unittest.TestCase):
    """Verify /update-link input validation, authorization, and DB integrity."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"

        for mod in (database, admin_panel, config, app_module):
            p = patch.object(mod, "DATABASE", self.db_path)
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
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("bob", "bob@example.com", "hash"),
        )
        self.alice_id = conn.execute(
            "SELECT id FROM users WHERE username = 'alice'"
        ).fetchone()[0]
        self.bob_id = conn.execute(
            "SELECT id FROM users WHERE username = 'bob'"
        ).fetchone()[0]

        self.alice_link_id = conn.execute(
            """
            INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, behavior_rule, created_at)
            VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
            """,
            (
                self.alice_id,
                "alice1",
                "https://alice-orig.example.com",
                "https://alice-ret.example.com",
                "https://alice-cta.example.com",
                "standard",
            ),
        ).lastrowid
        self.bob_link_id = conn.execute(
            """
            INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, behavior_rule, created_at)
            VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
            """,
            (
                self.bob_id,
                "bob1",
                "https://bob-orig.example.com",
                "",
                "",
                "standard",
            ),
        ).lastrowid
        conn.commit()
        conn.close()

    def _login_as(self, user_id, username):
        with self.client.session_transaction() as sess:
            sess["uid"] = user_id
            sess["username"] = username

    def _get_link_urls(self, link_id):
        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT primary_url, returning_url, cta_url, behavior_rule FROM links WHERE id = ?",
            (link_id,),
        ).fetchone()
        conn.close()
        return row

    def _assert_alice_link_unchanged(self):
        self.assertEqual(
            self._get_link_urls(self.alice_link_id),
            (
                "https://alice-orig.example.com",
                "https://alice-ret.example.com",
                "https://alice-cta.example.com",
                "standard",
            ),
        )

    def test_malformed_and_missing_json_body_return_400(self):
        self._login_as(self.alice_id, "alice")

        cases = [
            ("malformed_json", "{invalid json", "application/json"),
            ("empty_json_body", "", "application/json"),
            ("missing_content_type", json.dumps({"id": self.alice_link_id, "primary_url": "https://x.com"}), None),
            ("empty_post_no_content_type", None, None),
        ]
        for label, data, content_type in cases:
            with self.subTest(case=label):
                kwargs = {"data": data} if data is not None else {}
                if content_type is not None:
                    kwargs["content_type"] = content_type
                resp = self.client.post("/update-link", **kwargs)
                self.assertEqual(resp.status_code, 400)
                body = resp.get_json()
                self.assertIsInstance(body, dict)
                self.assertFalse(body.get("success"))

        self._assert_alice_link_unchanged()

    def test_non_object_json_payloads_return_400(self):
        self._login_as(self.alice_id, "alice")

        for payload in ([], [1, 2], "hello", 123, True, None):
            with self.subTest(payload=payload):
                resp = self.client.post(
                    "/update-link",
                    data=json.dumps(payload),
                    content_type="application/json",
                )
                self.assertEqual(resp.status_code, 400)
                body = resp.get_json()
                self.assertIsInstance(body, dict)
                self.assertFalse(body.get("success"))

        self._assert_alice_link_unchanged()

    def test_invalid_link_ids_return_400(self):
        self._login_as(self.alice_id, "alice")

        invalid_ids = [
            ("missing", ...),
            ("none", None),
            ("bool_true", True),
            ("bool_false", False),
            ("zero_int", 0),
            ("zero_str", "0"),
            ("negative_int", -1),
            ("negative_str", "-5"),
            ("float", 1.5),
            ("float_str", "1.5"),
            ("non_numeric_str", "abc"),
            ("empty_str", ""),
            ("blank_str", "   "),
            ("list", [1]),
            ("dict", {"id": 1}),
            ("too_large_int", 2**63),
            ("too_large_str", str(2**63)),
        ]
        for label, bad_id in invalid_ids:
            with self.subTest(case=label):
                payload = {"primary_url": "https://new.example.com"}
                if bad_id is not ...:
                    payload["id"] = bad_id
                resp = self.client.post("/update-link", json=payload)
                self.assertEqual(resp.status_code, 400)
                body = resp.get_json()
                self.assertIsInstance(body, dict)
                self.assertFalse(body.get("success"))

        self._assert_alice_link_unchanged()

    def test_missing_blank_or_non_string_primary_url_returns_400(self):
        self._login_as(self.alice_id, "alice")

        invalid_urls = [
            ("missing", ...),
            ("empty", ""),
            ("whitespace", "   \t\n  "),
            ("none", None),
            ("int", 123),
            ("bool", True),
            ("list", ["https://example.com"]),
            ("dict", {"url": "https://example.com"}),
        ]
        for label, bad_url in invalid_urls:
            with self.subTest(case=label):
                payload = {"id": self.alice_link_id}
                if bad_url is not ...:
                    payload["primary_url"] = bad_url
                resp = self.client.post("/update-link", json=payload)
                self.assertEqual(resp.status_code, 400)
                body = resp.get_json()
                self.assertIsInstance(body, dict)
                self.assertFalse(body.get("success"))

        self._assert_alice_link_unchanged()

    def test_invalid_optional_returning_and_cta_url_types_return_400(self):
        self._login_as(self.alice_id, "alice")

        for field in ("returning_url", "cta_url"):
            for bad_val in (None, 123, True, ["https://x.com"], {"url": "https://x.com"}):
                with self.subTest(field=field, bad_val=bad_val):
                    payload = {
                        "id": self.alice_link_id,
                        "primary_url": "https://new.example.com",
                        field: bad_val,
                    }
                    resp = self.client.post("/update-link", json=payload)
                    self.assertEqual(resp.status_code, 400)
                    body = resp.get_json()
                    self.assertIsInstance(body, dict)
                    self.assertFalse(body.get("success"))

        self._assert_alice_link_unchanged()

    def test_valid_positive_integer_id_updates_link(self):
        self._login_as(self.alice_id, "alice")

        resp = self.client.post(
            "/update-link",
            json={
                "id": self.alice_link_id,
                "primary_url": "  https://alice-int.example.com  ",
                "returning_url": "https://alice-ret2.example.com",
                "cta_url": "https://alice-cta2.example.com",
            },
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertTrue(body.get("success"))
        self.assertEqual(
            self._get_link_urls(self.alice_link_id),
            (
                "https://alice-int.example.com",
                "https://alice-ret2.example.com",
                "https://alice-cta2.example.com",
                "standard",
            ),
        )

    def test_valid_positive_numeric_string_id_updates_link(self):
        self._login_as(self.alice_id, "alice")

        resp = self.client.post(
            "/update-link",
            json={
                "id": str(self.alice_link_id),
                "primary_url": "https://alice-str.example.com",
                "returning_url": "",
                "cta_url": "",
            },
        )
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertTrue(body.get("success"))
        self.assertEqual(
            self._get_link_urls(self.alice_link_id),
            (
                "https://alice-str.example.com",
                "https://alice-str.example.com",
                "https://alice-str.example.com",
                "standard",
            ),
        )

    def test_omitted_optional_urls_preserve_existing_values(self):
        self._login_as(self.alice_id, "alice")

        resp = self.client.post(
            "/update-link",
            json={
                "id": self.alice_link_id,
                "primary_url": "https://new.example.com",
            },
        )

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_json().get("success"))
        self.assertEqual(
            self._get_link_urls(self.alice_link_id),
            (
                "https://new.example.com",
                "https://alice-ret.example.com",
                "https://alice-cta.example.com",
                "standard",
            ),
        )

    def test_whitespace_optional_urls_fall_back_to_primary(self):
        self._login_as(self.alice_id, "alice")
        primary = "https://new.example.com"

        resp = self.client.post(
            "/update-link",
            json={
                "id": self.alice_link_id,
                "primary_url": primary,
                "returning_url": "   ",
                "cta_url": "   ",
            },
        )

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_json().get("success"))
        self.assertEqual(
            self._get_link_urls(self.alice_link_id),
            (primary, primary, primary, "standard"),
        )

    def test_omitted_empty_optional_urls_fall_back_to_primary(self):
        self._login_as(self.bob_id, "bob")
        primary = "https://bob-new.example.com"

        resp = self.client.post(
            "/update-link",
            json={
                "id": self.bob_link_id,
                "primary_url": primary,
            },
        )

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.get_json().get("success"))
        self.assertEqual(
            self._get_link_urls(self.bob_link_id),
            (primary, primary, primary, "standard"),
        )
    def test_updating_another_users_link_returns_403_and_does_not_modify(self):
        self._login_as(self.alice_id, "alice")

        resp = self.client.post(
            "/update-link",
            json={
                "id": self.bob_link_id,
                "primary_url": "https://hijacked.example.com",
            },
        )
        self.assertEqual(resp.status_code, 403)
        body = resp.get_json()
        self.assertFalse(body.get("success"))
        self.assertEqual(
            self._get_link_urls(self.bob_link_id),
            ("https://bob-orig.example.com", "", "", "standard"),
        )

    # --- Expiry limits per plan (#257) ---

    def _set_plan(self, tier, paid_until=None):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "UPDATE users SET membership_tier = ?, premium_expires_at = ? WHERE id = ?",
            (tier, paid_until, self.alice_id),
        )
        conn.commit()
        conn.close()

    def _set_link_dates(self, created_at, expires_at):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "UPDATE links SET created_at = ?, expires_at = ? WHERE id = ?",
            (created_at.isoformat(), expires_at.isoformat(), self.alice_link_id),
        )
        conn.commit()
        conn.close()

    def _get_expiry(self):
        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT expires_at FROM links WHERE id = ?", (self.alice_link_id,)
        ).fetchone()
        conn.close()
        return row[0]

    def _update_expiry(self, expires_at):
        self._login_as(self.alice_id, "alice")
        return self.client.post(
            "/update-link",
            json={
                "id": self.alice_link_id,
                "primary_url": "https://alice-new.example.com",
                "expires_at": expires_at,
            },
        )

    def _assert_expiry_refused(self, expires_at):
        before = self._get_expiry()
        resp = self._update_expiry(expires_at)
        self.assertEqual(resp.status_code, 403)
        body = resp.get_json()
        self.assertFalse(body["success"])
        self.assertTrue(body["message"])
        self.assertEqual(self._get_expiry(), before)
        self._assert_alice_link_unchanged()

    def test_free_user_cannot_remove_expiry(self):
        created = utcnow() - timedelta(days=1)
        self._set_link_dates(created, created + timedelta(days=7))
        for blank in ("", "   ", None):
            with self.subTest(expires_at=blank):
                self._assert_expiry_refused(blank)

    def test_free_user_cannot_set_expiry_past_the_limit(self):
        created = utcnow() - timedelta(days=1)
        self._set_link_dates(created, created + timedelta(days=7))
        self._assert_expiry_refused((created + timedelta(days=7, minutes=1)).isoformat())

    def test_free_limit_counts_from_creation_and_not_from_today(self):
        created = utcnow() - timedelta(days=5)
        self._set_link_dates(created, created + timedelta(days=7))
        self._assert_expiry_refused((utcnow() + timedelta(days=6)).isoformat())

    def test_free_user_can_set_expiry_within_the_limit(self):
        created = utcnow() - timedelta(days=1)
        self._set_link_dates(created, created + timedelta(days=7))
        for days in (3, 7):
            with self.subTest(days=days):
                wanted = (created + timedelta(days=days)).isoformat()
                self.assertEqual(self._update_expiry(wanted).status_code, 200)
                self.assertEqual(self._get_expiry(), wanted)

    def test_expired_paid_plan_gets_the_free_limit(self):
        created = utcnow() - timedelta(days=1)
        self._set_link_dates(created, created + timedelta(days=7))
        self._set_plan("elite", (utcnow() - timedelta(days=1)).isoformat())
        self._assert_expiry_refused("")
        self._assert_expiry_refused((created + timedelta(days=30)).isoformat())

    def test_paid_plans_have_no_expiry_limit(self):
        created = utcnow() - timedelta(days=1)
        far = (utcnow() + timedelta(days=365)).isoformat()
        for tier in ("elite", "elite_pro"):
            with self.subTest(tier=tier):
                self._set_link_dates(created, created + timedelta(days=7))
                self._set_plan(tier, (utcnow() + timedelta(days=30)).isoformat())
                self.assertEqual(self._update_expiry(far).status_code, 200)
                self.assertEqual(self._get_expiry(), far)
                self.assertEqual(self._update_expiry("").status_code, 200)
                self.assertIsNone(self._get_expiry())


if __name__ == "__main__":
    unittest.main()

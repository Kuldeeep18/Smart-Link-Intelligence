"""End-to-end tests for enforcing saved preferences (issue #138)."""

import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import admin_panel
import app as app_module
import config
import database
from config import USER_SESSION_KEY
from database import prune_expired_visits, save_user_preferences
from routes.auth import send_optional_email


class PreferencesEnforcementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"
        for mod in (database, admin_panel, config, app_module):
            patcher = patch.object(mod, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()
        conn = self._conn()
        cols = [r[1] for r in conn.execute("PRAGMA table_info(links)")]
        if "security_profile_id" not in cols:
            conn.execute("ALTER TABLE links ADD COLUMN security_profile_id INTEGER")
            conn.commit()
        conn.execute(
            "CREATE TABLE IF NOT EXISTS security_profiles "
            "(id INTEGER PRIMARY KEY, user_id INTEGER, is_default INTEGER DEFAULT 0)"
        )
        conn.commit()
        conn.close()
        self.user_id = self._add_user("prefuser", "free")
        self._login(self.user_id)

    def _conn(self):
        return sqlite3.connect(self.db_path)

    def _add_user(self, username, tier):
        conn = self._conn()
        uid = conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier) "
            "VALUES (?, ?, ?, ?)",
            (username, f"{username}@example.com", "hash", tier),
        ).lastrowid
        conn.commit()
        conn.close()
        return uid

    def _login(self, uid):
        with self.client.session_transaction() as sess:
            sess[USER_SESSION_KEY] = uid

    def _set_tier(self, tier):
        conn = self._conn()

        expires_at = None
        if tier in ("elite", "elite_pro"):
            from datetime import datetime, timedelta, timezone
            expires_at = (
                datetime.now(timezone.utc) + timedelta(days=30)
            ).isoformat()

        conn.execute(
            """
            UPDATE users
            SET membership_tier = ?, premium_expires_at = ?
            WHERE id = ?
            """,
            (tier, expires_at, self.user_id),
        )
        conn.commit()
        conn.close()

    def _save(self, **overrides):
        prefs = {
            "default_behavior": "standard",
            "analytics_retention": 90,
            "email_notifications": 1,
            "auto_generate_codes": 1,
        }
        prefs.update(overrides)
        with self.flask_app.app_context():
            save_user_preferences(self.user_id, prefs)

    def _add_link(self, code="prefcode"):
        conn = self._conn()
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, "
            "cta_url, behavior_rule, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (self.user_id, code, "https://example.com",
             "https://example.com", "https://example.com", "standard",
             datetime.now(timezone.utc).replace(tzinfo=None).isoformat()),
        ).lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _add_visit(self, link_id, days_ago, ts=None):
        conn = self._conn()
        conn.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, user_agent, "
            "ts, behavior, browser, device, os, isp, region, country, "
            "city, timezone, referrer, ip_address, target_url) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (link_id, "s", "h", "ua",
             ts or (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days_ago)).isoformat(),
             "Curious", "Chrome", "Desktop", "Linux", "ISP", "Dhaka",
             "Bangladesh", "Dhaka", "Asia/Dhaka", "", "127.0.0.1",
             "https://example.com"),
        )
        conn.commit()
        conn.close()

    def _visit_count(self):
        conn = self._conn()
        count = conn.execute("SELECT COUNT(*) FROM visits").fetchone()[0]
        conn.close()
        return count

    def _link(self, code):
        conn = self._conn()
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM links WHERE code = ?", (code,)
        ).fetchone()
        conn.close()
        return row

    def test_dashboard_preselects_progression_for_paid_tier(self):
        self._set_tier("elite")
        self._save(default_behavior="progression", auto_generate_codes=0)
        page = self.client.get("/dashboard")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'value="progression" selected', page.data)
        self.assertIn(b'id="customAlias"', page.data)
        self.assertIn(b"required", page.data.split(b'id="customAlias"')[1][:200])

    def test_dashboard_free_tier_falls_back_to_standard(self):
        self._save(default_behavior="progression")
        page = self.client.get("/dashboard")
        self.assertIn(b'value="standard" selected', page.data)
        self.assertNotIn(b'value="progression" selected', page.data)

    def test_create_rejects_blank_alias_when_auto_generate_off(self):
        self._save(auto_generate_codes=0)
        response = self.client.post(
            "/create", data={"primary_url": "https://example.com"}
        )
        self.assertEqual(response.status_code, 302)
        conn = self._conn()
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM links").fetchone()[0], 0
        )
        conn.close()
        with self.client.session_transaction() as sess:
            flashes = [msg for _, msg in sess.get("_flashes", [])]
        self.assertTrue(any("Custom alias is required" in m for m in flashes))

    def test_create_uses_default_behavior_and_free_tier_enforcement(self):
        self._set_tier("elite")
        self._save(default_behavior="progression")
        self.client.post("/create", data={
            "primary_url": "https://example.com",
            "code": "elitepref",
            "returning_url": "https://example.com/back",
            "cta_url": "https://example.com/cta",
        })
        self.assertEqual(self._link("elitepref")["behavior_rule"], "progression")

        self._set_tier("free")
        self.client.post("/create", data={
            "primary_url": "https://example.com",
            "code": "freepref",
            "returning_url": "https://example.com/back",
            "cta_url": "https://example.com/cta",
        })
        self.assertEqual(self._link("freepref")["behavior_rule"], "standard")

    def test_prune_expired_visits_honors_retention_and_forever(self):
        link_id = self._add_link()
        self._add_visit(link_id, days_ago=40)
        self._add_visit(link_id, days_ago=5)

        self._save(analytics_retention=0)
        with self.flask_app.app_context():
            self.assertEqual(prune_expired_visits(self.user_id), 0)
        self.assertEqual(self._visit_count(), 2)

        self._save(analytics_retention=30)
        with self.flask_app.app_context():
            self.assertEqual(prune_expired_visits(self.user_id), 1)
        self.assertEqual(self._visit_count(), 1)

    def test_prune_all_users_and_analytics_filters_without_deleting(self):
        link_id = self._add_link()
        self._add_visit(link_id, days_ago=100)
        self._add_visit(link_id, days_ago=1)
        self._save(analytics_retention=90)

        page = self.client.get("/links/prefcode")
        self.assertEqual(page.status_code, 200)
        self.assertEqual(self._visit_count(), 2)

        with self.flask_app.app_context():
            self.assertEqual(prune_expired_visits(), 1)
        self.assertEqual(self._visit_count(), 1)

    def test_negative_retention_keeps_all_visits(self):
        link_id = self._add_link()
        self._add_visit(link_id, days_ago=400)
        self._save(analytics_retention=-30)
        with self.flask_app.app_context():
            self.assertEqual(prune_expired_visits(self.user_id), 0)
        self.assertEqual(self._visit_count(), 1)

    def test_missing_preferences_row_uses_default_retention(self):
        link_id = self._add_link()
        self._add_visit(link_id, days_ago=100)
        self._add_visit(link_id, days_ago=1)
        with self.flask_app.app_context():
            self.assertEqual(prune_expired_visits(self.user_id), 1)
        self.assertEqual(self._visit_count(), 1)

    def test_timestamp_separator_does_not_shift_cutoff(self):
        link_id = self._add_link()
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        kept = (now - timedelta(days=29, hours=23)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        expired = (now - timedelta(days=30, hours=1)).isoformat()
        self._add_visit(link_id, days_ago=0, ts=kept)
        self._add_visit(link_id, days_ago=0, ts=expired)
        self._save(analytics_retention=30)
        with self.flask_app.app_context():
            self.assertEqual(prune_expired_visits(self.user_id), 1)
        self.assertEqual(self._visit_count(), 1)

    def test_exports_and_overview_filter_by_retention(self):
        link_id = self._add_link()
        self._add_visit(link_id, days_ago=40)
        self._add_visit(link_id, days_ago=5)
        self._save(analytics_retention=30)

        csv_page = self.client.get("/links/prefcode/csv")
        self.assertEqual(csv_page.status_code, 200)
        self.assertIn(b"Summary,Total Clicks,1", csv_page.data)

        excel_page = self.client.get("/links/prefcode/export-excel")
        self.assertEqual(excel_page.status_code, 200)
        self.assertIn(b"Total Records: 1", excel_page.data)

        overview = self.client.get("/analytics-overview")
        self.assertEqual(overview.status_code, 200)
        self.assertIn(b'<h4 class="mb-0">1</h4>', overview.data)
        self.assertEqual(self._visit_count(), 2)

    def test_optional_email_respects_preference(self):
        self._save(email_notifications=0)
        with self.flask_app.app_context(), \
                patch("routes.auth.send_email") as mock_email:
            sent = send_optional_email(
                self.user_id, "prefuser@example.com", "Hi", "<p>Hi</p>"
            )
        self.assertFalse(sent)
        mock_email.assert_not_called()

        self._save(email_notifications=1)
        with self.flask_app.app_context(), \
                patch("routes.auth.send_email") as mock_email:
            sent = send_optional_email(
                self.user_id, "prefuser@example.com", "Hi", "<p>Hi</p>"
            )
        self.assertTrue(sent)
        mock_email.assert_called_once()

    def test_password_reset_email_always_sent(self):
        self._save(email_notifications=0)
        with patch("routes.auth.send_email") as mock_email:
            response = self.client.post(
                "/forgot-password", data={"email": "prefuser@example.com"}
            )
        self.assertIn(response.status_code, (200, 302))
        mock_email.assert_called_once()


if __name__ == "__main__":
    unittest.main()

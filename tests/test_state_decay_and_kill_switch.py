"""Regression tests for STATE_DECAY_DAYS vs kill-switch deactivation (#203)."""
import hashlib
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import admin_panel
import app as app_module
import config
import database
from routes.links import _evaluate_and_persist_state
from utils import utcnow

LOC_MOCK = {"country": "US", "city": "Local", "latitude": 0.0, "longitude": 0.0, "timezone": "UTC"}
ISP_MOCK = {"isp": "Local", "hostname": "localhost", "org": "Local"}
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0"}


class StateDecayAndKillSwitchTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmpdir.cleanup)
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        for mod in (database, admin_panel, config, app_module):
            p = patch.object(mod, "DATABASE", self.db_path)
            p.start()
            self.addCleanup(p.stop)
        for target, value in (
            ("routes.links.detect_region", "Local"),
            ("routes.links.get_detailed_location", LOC_MOCK),
            ("routes.links.get_isp_info", ISP_MOCK),
        ):
            p = patch(target, return_value=value)
            p.start()
            self.addCleanup(p.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = self._conn()
        for name, tier in (("free_user", "free"), ("elite_user", "elite"), ("pro_user", "elite_pro")):
            expiry = (
                (utcnow() + timedelta(days=30)).isoformat()
                if tier in ("elite", "elite_pro")
                else None
            )
            conn.execute(
                """
                INSERT INTO users (
                    username, email, password_hash,
                    membership_tier, premium_expires_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, f"{name}@example.com", "hash", tier, expiry),
            )
        self.free_id = conn.execute("SELECT id FROM users WHERE username='free_user'").fetchone()[0]
        self.elite_id = conn.execute("SELECT id FROM users WHERE username='elite_user'").fetchone()[0]
        self.pro_id = conn.execute("SELECT id FROM users WHERE username='pro_user'").fetchone()[0]
        conn.commit()
        conn.close()

    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _login(self, user_id, username):
        with self.client.session_transaction() as sess:
            sess["uid"] = user_id
            sess["username"] = username

    def _add_link(self, user_id, code, state="Active", security_profile_id=None):
        conn = self._conn()
        cur = conn.execute(
            """
            INSERT INTO links (
                user_id, code, primary_url, state, created_at, security_profile_id
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (user_id, code, f"https://example.com/{code}", state, utcnow().isoformat(), security_profile_id),
        )
        link_id = cur.lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _add_visit(self, link_id, ts, is_suspicious=0):
        conn = self._conn()
        conn.execute(
            """
            INSERT INTO visits (
                link_id, session_id, ip_hash, user_agent, ts, behavior, is_suspicious
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (link_id, "s1", "h1", "Mozilla/5.0", ts.isoformat(), "Curious", is_suspicious),
        )
        conn.commit()
        conn.close()

    def test_decay_does_not_auto_disable_free_or_elite_links_and_allows_legitimate_visit(self):
        for user_id, code in ((self.free_id, "freedecay"), (self.elite_id, "elitedecay")):
            link_id = self._add_link(user_id, code, state="Active")
            self._add_visit(link_id, utcnow() - timedelta(days=config.STATE_DECAY_DAYS + 5))

            with self.flask_app.app_context():
                conn = database.get_db()
                link = conn.execute("SELECT * FROM links WHERE id = ?", (link_id,)).fetchone()
                new_state = _evaluate_and_persist_state(link, utcnow(), {"health_kill_switch": 20})
                self.assertEqual(new_state, "Inactive")

            conn = self._conn()
            row = conn.execute(
                "SELECT state, auto_disabled, protection_level, ddos_detected_at FROM links WHERE id = ?",
                (link_id,),
            ).fetchone()
            conn.close()
            self.assertEqual(row["state"], "Inactive")
            self.assertEqual(row["auto_disabled"], 0)
            self.assertEqual(row["protection_level"], 0)
            self.assertIsNone(row["ddos_detected_at"])

            resp = self.client.get(f"/r/{code}?direct=true", headers=UA)
            self.assertEqual(resp.status_code, 302)
            self.assertIn(f"https://example.com/{code}", resp.headers["Location"])

            conn = self._conn()
            after = conn.execute(
                "SELECT state, auto_disabled, protection_level FROM links WHERE id = ?",
                (link_id,),
            ).fetchone()
            conn.close()
            self.assertEqual(after["state"], "Active")
            self.assertEqual(after["auto_disabled"], 0)
            self.assertEqual(after["protection_level"], 0)

    def test_owner_can_pause_and_resume_decayed_links_across_endpoints(self):
        self._login(self.free_id, "free_user")
        link_id = self._add_link(self.free_id, "decayed1", state="Active")
        self._add_visit(link_id, utcnow() - timedelta(days=config.STATE_DECAY_DAYS + 2))

        with self.flask_app.app_context():
            conn = database.get_db()
            link = conn.execute("SELECT * FROM links WHERE id = ?", (link_id,)).fetchone()
            _evaluate_and_persist_state(link, utcnow(), {"health_kill_switch": 20})

        # 1. /toggle-link/<id> pause + resume
        r1 = self.client.post(f"/toggle-link/{link_id}", headers={"X-Requested-With": "XMLHttpRequest"})
        self.assertEqual(r1.status_code, 200)
        self.assertTrue(r1.get_json()["paused"])
        r2 = self.client.post(f"/toggle-link/{link_id}", headers={"X-Requested-With": "XMLHttpRequest"})
        self.assertEqual(r2.status_code, 200)
        self.assertFalse(r2.get_json()["paused"])

        # 2. /links/bulk-status pause + resume
        b1 = self.client.post("/links/bulk-status", json={"link_ids": [link_id], "action": "pause"})
        self.assertEqual(b1.status_code, 200)
        b2 = self.client.post("/links/bulk-status", json={"link_ids": [link_id], "action": "resume"})
        self.assertEqual(b2.status_code, 200)
        self.assertEqual(b2.get_json()["updated_ids"], [link_id])

        # 3. PATCH /api/v1/links/<code> pause + resume
        raw_token = "sli_test_token_decay_123"
        key_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        conn = self._conn()
        conn.execute(
            "INSERT INTO api_keys (user_id, name, key_prefix, key_hash) VALUES (?, 'test-key', ?, ?)",
            (self.free_id, raw_token[:8], key_hash),
        )
        conn.commit()
        conn.close()
        api_headers = {"Authorization": f"Bearer {raw_token}"}

        a1 = self.client.patch("/api/v1/links/decayed1", json={"state": "Paused"}, headers=api_headers)
        self.assertEqual(a1.status_code, 200)
        a2 = self.client.patch("/api/v1/links/decayed1", json={"state": "Active"}, headers=api_headers)
        self.assertEqual(a2.status_code, 200)
        self.assertEqual(a2.get_json()["link"]["state"], "Active")

    def test_kill_switch_still_auto_disables_elite_pro_links(self):
        conn = self._conn()
        profile_id = conn.execute(
            "INSERT INTO security_profiles "
            "(user_id, profile_name, suspicious_threshold, ddos_threshold, health_kill_switch, is_default) "
            "VALUES (?, ?, 50, 100, 2, 0)",
            (self.pro_id, "pro_strict"),
        ).lastrowid
        conn.commit()
        conn.close()

        link_id = self._add_link(self.pro_id, "prokill", state="Active", security_profile_id=profile_id)
        now = utcnow()
        for _ in range(2):
            self._add_visit(link_id, now, is_suspicious=1)

        with self.flask_app.app_context():
            conn = database.get_db()
            link = conn.execute("SELECT * FROM links WHERE id = ?", (link_id,)).fetchone()
            new_state = _evaluate_and_persist_state(link, now, {"health_kill_switch": 2})
            self.assertEqual(new_state, "Inactive")

        conn = self._conn()
        row = conn.execute(
            "SELECT state, auto_disabled, protection_level, ddos_detected_at FROM links WHERE id = ?",
            (link_id,),
        ).fetchone()
        conn.close()
        self.assertEqual(row["state"], "Inactive")
        self.assertEqual(row["auto_disabled"], 1)
        self.assertEqual(row["protection_level"], 5)
        self.assertIsNotNone(row["ddos_detected_at"])


if __name__ == "__main__":
    unittest.main()

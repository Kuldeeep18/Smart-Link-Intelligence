import hashlib
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

from werkzeug.security import generate_password_hash

import admin_panel
import app as app_module
import config
import database


class BehaviorClassificationRouteTests(unittest.TestCase):
    PRIMARY = "https://example.com/primary"
    RETURNING = "https://example.com/returning"
    CTA = "https://example.com/cta"

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.orig_dbs = (config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE)
        config.DATABASE = self.db_path
        database.DATABASE = self.db_path
        app_module.DATABASE = self.db_path
        admin_panel.DATABASE = self.db_path

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.flask_app.config["WTF_CSRF_ENABLED"] = False

        conn = sqlite3.connect(self.db_path)
        expires = (datetime.now(timezone.utc) + timedelta(days=30)).replace(tzinfo=None).isoformat()
        conn.execute(
            """
            INSERT INTO users (username, email, password_hash, membership_tier, premium_expires_at, is_premium)
            VALUES (?, ?, ?, 'elite_pro', ?, 1)
            """,
            ("owner", "owner@example.com", "hash", expires),
        )
        self.user_id = conn.execute("SELECT id FROM users WHERE username = 'owner'").fetchone()[0]
        conn.commit()
        conn.close()

        for target, value in (
            ("routes.links.detect_region", "Local"),
            (
                "routes.links.get_detailed_location",
                {"country": "Local", "city": "Local", "latitude": None, "longitude": None, "timezone": "UTC"},
            ),
            ("routes.links.get_isp_info", {"isp": "Unknown", "hostname": "Unknown", "org": "Unknown"}),
        ):
            patcher = patch(target, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE = self.orig_dbs
        self.tmpdir.cleanup()

    def _insert_link(self, code, *, behavior_rule="progression", rule_id=None, password=None):
        conn = sqlite3.connect(self.db_path)
        try:
            pw_hash = generate_password_hash(password) if password else None
            created_at = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
            cursor = conn.execute(
                """
                INSERT INTO links (
                    user_id, code, primary_url, returning_url, cta_url,
                    behavior_rule, behavior_rule_id, password_hash, state, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Active', ?)
                """,
                (
                    self.user_id,
                    code,
                    self.PRIMARY,
                    self.RETURNING,
                    self.CTA,
                    behavior_rule,
                    rule_id,
                    pw_hash,
                    created_at,
                ),
            )
            link_id = cursor.lastrowid
            conn.commit()
            return link_id
        finally:
            conn.close()

    def _seed_other_visits(self, link_id, count=50):
        conn = sqlite3.connect(self.db_path)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        for i in range(count):
            ts = (now - timedelta(minutes=i + 1)).isoformat()
            conn.execute(
                """
                INSERT INTO visits (link_id, session_id, ip_hash, user_agent, ts, behavior, is_suspicious, target_url)
                VALUES (?, ?, ?, 'Mozilla/5.0 TestBrowser', ?, 'Curious', 0, ?)
                """,
                (link_id, f"other-sess-{i}", f"ip-{i}", ts, self.PRIMARY),
            )
        conn.commit()
        conn.close()

    def _latest_visit(self, link_id, session_id):
        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT behavior, target_url FROM visits WHERE link_id = ? AND session_id = ? ORDER BY id DESC LIMIT 1",
            (link_id, session_id),
        ).fetchone()
        conn.close()
        return row

    def _insert_custom_rule(self, interested_threshold, engaged_threshold, returning_window_hours=48):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.execute(
            """
            INSERT INTO behavior_rules (
                user_id, rule_name, returning_window_hours, interested_threshold, engaged_threshold, is_default
            )
            VALUES (?, 'Custom Rule', ?, ?, ?, 0)
            """,
            (self.user_id, returning_window_hours, interested_threshold, engaged_threshold),
        )
        rule_id = cursor.lastrowid
        conn.commit()
        conn.close()
        return rule_id

    def test_new_visitor_is_curious_after_other_visitors_clicks(self):
        link_id = self._insert_link("multi1")
        self._seed_other_visits(link_id, count=50)

        client = self.flask_app.test_client()
        with client.session_transaction() as sess:
            sess["sid"] = "fresh-visitor"

        resp = client.get("/r/multi1", headers={"User-Agent": "Mozilla/5.0 TestBrowser"})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.location, self.PRIMARY)
        self.assertEqual(self._latest_visit(link_id, "fresh-visitor"), ("Curious", self.PRIMARY))

    def test_default_progression_routes_by_visitor_history(self):
        link_id = self._insert_link("prog1")
        client = self.flask_app.test_client()
        with client.session_transaction() as sess:
            sess["sid"] = "visitor-a"

        expected = [
            ("Curious", self.PRIMARY),
            ("Interested", self.RETURNING),
            ("Highly engaged", self.CTA),
        ]
        for behavior, target in expected:
            resp = client.get("/r/prog1", headers={"User-Agent": "Mozilla/5.0 TestBrowser"})
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp.location, target)
            self.assertEqual(self._latest_visit(link_id, "visitor-a"), (behavior, target))

    def test_custom_rule_thresholds_drive_progression_routing(self):
        rule_id = self._insert_custom_rule(interested_threshold=3, engaged_threshold=5)
        link_id = self._insert_link("cust1", rule_id=rule_id)
        self._seed_other_visits(link_id, count=10)

        client = self.flask_app.test_client()
        with client.session_transaction() as sess:
            sess["sid"] = "visitor-b"

        expected = [
            ("Curious", self.PRIMARY),
            ("Curious", self.PRIMARY),
            ("Interested", self.RETURNING),
            ("Interested", self.RETURNING),
            ("Highly engaged", self.CTA),
        ]
        for behavior, target in expected:
            resp = client.get("/r/cust1", headers={"User-Agent": "Mozilla/5.0 TestBrowser"})
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp.location, target)
            self.assertEqual(self._latest_visit(link_id, "visitor-b"), (behavior, target))

    def test_password_protected_link_scopes_behavior_per_visitor(self):
        link_id = self._insert_link("pw1", password="secret-pass")
        self._seed_other_visits(link_id, count=20)

        client = self.flask_app.test_client()
        with client.session_transaction() as sess:
            sess["sid"] = "pw-visitor"

        resp1 = client.post(
            "/p/pw1?direct=true",
            data={"password": "secret-pass"},
            headers={"User-Agent": "Mozilla/5.0 TestBrowser"},
        )
        self.assertEqual(resp1.status_code, 302)
        self.assertEqual(resp1.location, self.PRIMARY)
        self.assertEqual(self._latest_visit(link_id, "pw-visitor"), ("Curious", self.PRIMARY))

        resp2 = client.post(
            "/p/pw1?direct=true",
            data={"password": "secret-pass"},
            headers={"User-Agent": "Mozilla/5.0 TestBrowser"},
        )
        self.assertEqual(resp2.status_code, 302)
        self.assertEqual(resp2.location, self.RETURNING)
        self.assertEqual(self._latest_visit(link_id, "pw-visitor"), ("Interested", self.RETURNING))


if __name__ == "__main__":
    unittest.main()

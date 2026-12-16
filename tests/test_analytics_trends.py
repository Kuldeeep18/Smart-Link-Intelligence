import hashlib
import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

import admin_panel
import app as app_module
import config
import database
from routes.links import _compute_week_trend


class AnalyticsTrendsTests(unittest.TestCase):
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
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        cols = {row[1] for row in conn.execute("PRAGMA table_info(links)").fetchall()}
        if "security_profile_id" not in cols:
            conn.execute("ALTER TABLE links ADD COLUMN security_profile_id INTEGER")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS security_profiles (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, profile_name TEXT NOT NULL, is_default INTEGER DEFAULT 0)"
        )
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("alice", "alice@example.com", "hash"),
        )
        self.user_id = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        conn.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at) VALUES (?, ?, ?, datetime('now'))",
            (self.user_id, "trend1", "https://example.com"),
        )
        self.link_id = conn.execute("SELECT id FROM links WHERE code = 'trend1'").fetchone()[0]
        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
            sess["username"] = "alice"

    def tearDown(self):
        config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE = self.orig_dbs
        self.tmpdir.cleanup()

    def test_compute_week_trend_helper(self):
        self.assertEqual(_compute_week_trend(5, 0)["has_prior"], False)
        self.assertEqual(_compute_week_trend(5, 0)["label"], "No prior week data")
        self.assertEqual(_compute_week_trend(3, 2)["label"], "+50%")
        self.assertEqual(_compute_week_trend(1, 2)["label"], "-50%")
        self.assertEqual(_compute_week_trend(2, 2)["label"], "0%")

    def test_analytics_shows_default_rule_and_no_prior_week_data(self):
        now = datetime.utcnow()
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, ts, browser, isp, is_suspicious) VALUES (?, ?, ?, ?, 'Chrome', 'ISP', 0)",
            (self.link_id, "s1", "ip1", (now - timedelta(days=1)).isoformat()),
        )
        conn.commit()
        conn.close()

        resp = self.client.get("/links/trend1")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Default Rule", resp.data)
        self.assertNotIn(b"250_Members_LeadTest", resp.data)
        self.assertIn(b"No prior week data", resp.data)
        self.assertNotIn(b"+12%", resp.data)
        self.assertNotIn(b"+8%", resp.data)

    def test_analytics_computes_real_week_over_week_deltas(self):
        now = datetime.utcnow()
        conn = sqlite3.connect(self.db_path)
        # Prior week: 2 clicks, 1 unique visitor
        for idx in range(2):
            conn.execute(
                "INSERT INTO visits (link_id, session_id, ip_hash, ts, browser, isp, is_suspicious) VALUES (?, ?, ?, ?, 'Chrome', 'ISP', 0)",
                (self.link_id, f"old_{idx}", "ip_old", (now - timedelta(days=10)).isoformat()),
            )
        # Current week: 3 clicks (+50%), 2 unique visitors (+100%)
        for idx, ip in enumerate(("ip_a", "ip_a", "ip_b")):
            conn.execute(
                "INSERT INTO visits (link_id, session_id, ip_hash, ts, browser, isp, is_suspicious) VALUES (?, ?, ?, ?, 'Chrome', 'ISP', 0)",
                (self.link_id, f"cur_{idx}", ip, (now - timedelta(days=1)).isoformat()),
            )
        conn.commit()
        conn.close()

        resp = self.client.get("/links/trend1")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"+50%", resp.data)
        self.assertIn(b"+100%", resp.data)


if __name__ == "__main__":
    unittest.main()

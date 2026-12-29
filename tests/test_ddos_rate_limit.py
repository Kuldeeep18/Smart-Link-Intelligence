import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import app as app_module
import config
import database
import ddos_protection


LOC_MOCK = {
    "country": "US",
    "city": "Local",
    "latitude": 0.0,
    "longitude": 0.0,
    "timezone": "UTC",
}
ISP_MOCK = {"isp": "Local", "hostname": "localhost", "org": "Local"}


class TestPerIpRateLimiting(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.test_db = os.path.join(self.tmpdir.name, "test_smart_links.db")
        self.orig_config_db = config.DATABASE
        self.orig_database_db = database.DATABASE
        self.orig_app_db = app_module.DATABASE

        config.DATABASE = self.test_db
        database.DATABASE = self.test_db
        app_module.DATABASE = self.test_db

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.test_db)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        elite_pro_expiry = (
            datetime.now(timezone.utc) + timedelta(days=30)
        ).isoformat()

        # Create an active Elite Pro user
        cur.execute(
            """
            INSERT INTO users
            (username, email, password_hash, membership_tier, premium_expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "elitepro",
                "elitepro@example.com",
                "hash",
                "elite_pro",
                elite_pro_expiry,
            ),
        )
        elite_pro_user_id = cur.lastrowid

        # Create a Free user
        cur.execute(
            """
            INSERT INTO users
            (username, email, password_hash, membership_tier)
            VALUES (?, ?, ?, ?)
            """,
            ("freeuser", "free@example.com", "hash", "free"),
        )
        free_user_id = cur.lastrowid

        # Create Elite Pro user's link
        cur.execute(
            """
            INSERT INTO links (user_id, code, primary_url, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                elite_pro_user_id,
                "pro123",
                "https://example.com/pro",
                "2026-01-01T00:00:00",
            ),
        )
        self.pro_link_id = cur.lastrowid

        # Create Free user's link
        cur.execute(
            """
            INSERT INTO links (user_id, code, primary_url, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (
                free_user_id,
                "free123",
                "https://example.com/free",
                "2026-01-01T00:00:00",
            ),
        )
        self.free_link_id = cur.lastrowid

        conn.commit()
        conn.close()

    def tearDown(self):
        config.DATABASE = self.orig_config_db
        database.DATABASE = self.orig_database_db
        app_module.DATABASE = self.orig_app_db
        try:
            self.tmpdir.cleanup()
        except PermissionError:
            pass

    def test_shared_ddos_instance_registered_on_app_extensions(self):
        self.assertIn("ddos", self.flask_app.extensions)
        ddos = self.flask_app.extensions["ddos"]
        self.assertIsInstance(ddos, ddos_protection.DDoSProtection)
        self.assertEqual(ddos.db_path, self.test_db)
        self.assertFalse(hasattr(ddos, "blocked_ips"))

    def test_elite_pro_per_ip_rate_limit_triggers_after_60_requests(self):
        headers = {"User-Agent": "Mozilla/5.0", "X-Forwarded-For": "203.0.113.10"}

        ddos = self.flask_app.extensions["ddos"]
        with (
            patch("routes.links.detect_region", return_value="Local"),
            patch("routes.links.get_detailed_location", return_value=LOC_MOCK),
            patch("routes.links.get_isp_info", return_value=ISP_MOCK),
            patch("routes.links.detect_suspicious", return_value=False),
            patch.object(ddos, "detect_ddos_attack", return_value=(False, "", 0)),
        ):
            for _ in range(61):
                resp = self.client.get("/r/pro123", headers=headers, follow_redirects=False)
                self.assertIn(resp.status_code, (200, 302))
                self.assertNotIn(b"Rate Limited", resp.data)

            blocked_resp = self.client.get("/r/pro123", headers=headers, follow_redirects=False)
            self.assertEqual(blocked_resp.status_code, 429)
            self.assertIn(b"Rate Limited", blocked_resp.data)

        conn = sqlite3.connect(self.test_db)
        rows = conn.execute(
            "SELECT event_type FROM ddos_events WHERE link_id = ?",
            (self.pro_link_id,),
        ).fetchall()
        conn.close()
        self.assertIn(("rate_limit",), rows)

    def test_blocked_status_codes_on_redirect_and_password_routes(self):
        conn = sqlite3.connect(self.test_db)
        conn.execute(
            """
            INSERT INTO links (user_id, code, primary_url, created_at, password_hash)
            SELECT user_id, 'propwd', primary_url, created_at, 'test-password-hash'
            FROM links WHERE id = ?
            """,
            (self.pro_link_id,),
        )
        conn.commit()
        conn.close()

        ddos = self.flask_app.extensions["ddos"]
        cases = (
            ("disabled", 403, b"Link Disabled", (True, "disabled"), (True, "rate_limited")),
            ("temporary_disabled", 403, b"Temporarily Unavailable", (True, "temporary_disabled"), (True, "rate_limited")),
            ("burst_attack", 403, b"Blocked", (False, ""), (False, "burst_attack")),
            ("rate_limited", 429, b"Rate Limited", (False, ""), (False, "rate_limited")),
        )

        for endpoint in ("/r/pro123", "/p/propwd"):
            for name, expected_status, expected_text, protection, rate_result in cases:
                with self.subTest(endpoint=endpoint, status=name):
                    with (
                        patch.object(ddos, "detect_ddos_attack", return_value=(False, "", 0)),
                        patch.object(ddos, "is_link_protected", return_value=protection),
                        patch.object(ddos, "check_rate_limit", return_value=rate_result),
                    ):
                        response = self.client.get(endpoint, follow_redirects=False)

                    self.assertEqual(response.status_code, expected_status)
                    self.assertIn(expected_text, response.data)

    def test_free_tier_link_is_not_rate_limited(self):
        headers = {"User-Agent": "Mozilla/5.0", "X-Forwarded-For": "203.0.113.20"}
        ddos = self.flask_app.extensions["ddos"]
        with (
            patch("routes.links.detect_region", return_value="Local"),
            patch("routes.links.get_detailed_location", return_value=LOC_MOCK),
            patch("routes.links.get_isp_info", return_value=ISP_MOCK),
            patch("routes.links.detect_suspicious", return_value=False),
            patch.object(ddos, "detect_ddos_attack", return_value=(False, "", 0)),
        ):
            for _ in range(65):
                resp = self.client.get("/r/free123", headers=headers, follow_redirects=False)
                self.assertEqual(resp.status_code, 302)


if __name__ == "__main__":
    unittest.main()

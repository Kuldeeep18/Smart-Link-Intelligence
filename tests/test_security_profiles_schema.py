"""ensure_db() must create the security profile schema on fresh and older databases (#11)."""
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import admin_panel
import app as app_module
import config
import database
import ddos_protection
from datetime import datetime, timedelta, timezone

PASSWORD = "Str0ng!pass"
PROFILE = {
    "profile_name": "Strict",
    "requests_per_ip_per_minute": "30",
    "requests_per_ip_per_hour": "500",
    "requests_per_link_per_minute": "200",
    "burst_threshold": "50",
    "suspicious_threshold": "5",
    "ddos_threshold": "25",
    "rapid_click_limit": "0.5",
    "health_kill_switch": "4",
    "detection_window_minutes": "10",
}


class SecurityProfilesSchemaTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmpdir.cleanup)
        self.db_path = os.path.join(self.tmpdir.name, "fresh.db")
        for mod in (database, admin_panel, config, app_module, ddos_protection):
            p = patch.object(mod, "DATABASE", self.db_path)
            p.start()
            self.addCleanup(p.stop)
        p = patch("routes.auth.send_email")
        p.start()
        self.addCleanup(p.stop)

    def _db(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        self.addCleanup(conn.close)
        return conn

    def test_signup_link_and_profile_creation_on_empty_database(self):
        app = app_module.create_app()
        app.config["TESTING"] = True
        client = app.test_client()

        client.post("/signup", data={
            "username": "alice", "email": "alice@example.com", "terms": "on",
            "password": PASSWORD, "confirm_password": PASSWORD,
        })
        client.post("/create", data={"primary_url": "https://example.com", "code": "fresh1"})
        db = self._db()
        link = db.execute("SELECT * FROM links WHERE code = 'fresh1'").fetchone()
        self.assertIsNotNone(link)
        self.assertIsNone(link["security_profile_id"])

        # The context processor queries security_profiles on every elite_pro page.
        expires_at = (
            datetime.now(timezone.utc) + timedelta(days=30)
        ).isoformat()

        db.execute(
            """
            UPDATE users
            SET membership_tier = 'elite_pro',
                premium_expires_at = ?
            WHERE username = 'alice'
            """,
            (expires_at,),
        )
        db.commit()
        self.assertEqual(client.get("/dashboard").status_code, 200)

        client.post("/ddos-protection/security-profiles/create", data=PROFILE)
        profile = db.execute("SELECT * FROM security_profiles").fetchone()
        for field, value in PROFILE.items():
            self.assertEqual(str(profile[field]), value, field)
        page = client.get("/ddos-protection/security-profiles")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Strict", page.data)

        client.post("/create", data={
            "primary_url": "https://example.com", "code": "fresh2",
            "security_profile_id": str(profile["id"]),
        })
        link = db.execute("SELECT * FROM links WHERE code = 'fresh2'").fetchone()
        self.assertEqual(link["security_profile_id"], profile["id"])
        self.assertEqual(client.get("/links/fresh2").status_code, 200)

    def test_older_database_is_upgraded_and_keeps_its_links(self):
        db = self._db()
        db.execute(
            "CREATE TABLE links (id INTEGER PRIMARY KEY, user_id INTEGER, code TEXT, "
            "primary_url TEXT, created_at TEXT)"
        )
        db.execute("INSERT INTO links (code, primary_url) VALUES ('old1', 'https://example.com')")
        db.commit()

        database.ensure_db()
        database.ensure_db()

        link = db.execute("SELECT * FROM links").fetchone()
        self.assertEqual(link["code"], "old1")
        self.assertIsNone(link["security_profile_id"])
        self.assertEqual(db.execute("SELECT COUNT(*) FROM security_profiles").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()

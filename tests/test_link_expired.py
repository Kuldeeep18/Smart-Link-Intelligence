"""Expired, inactive, and timezone-aware public link responses."""
import hashlib
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1, dklen
    )

import admin_panel
import app as app_module
import config
import database
from routes.links import _parse_utc_naive


class ParseUtcNaiveTests(unittest.TestCase):
    def test_z_and_offset_become_naive_utc(self):
        self.assertEqual(_parse_utc_naive("2020-01-01T00:00:00Z"), datetime(2020, 1, 1))
        self.assertEqual(_parse_utc_naive("2020-01-01T05:30:00+05:30"), datetime(2020, 1, 1))
        self.assertEqual(_parse_utc_naive("2020-01-01T00:00:00"), datetime(2020, 1, 1))


class LinkExpiredPageTests(unittest.TestCase):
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
            ("alice", "a@example.com", "hash"),
        )
        self.uid = conn.execute("SELECT id FROM users").fetchone()[0]
        conn.commit()
        conn.close()

    def _insert_link(self, code, **fields):
        columns = ["user_id", "code", "primary_url", "returning_url", "cta_url", "behavior_rule", "created_at"]
        values = [self.uid, code, "https://example.com", "https://example.com", "https://example.com", "standard", "2020-01-01T00:00:00"]
        for key, value in fields.items():
            columns.append(key)
            values.append(value)
        placeholders = ", ".join("?" for _ in columns)
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            f"INSERT INTO links ({', '.join(columns)}) VALUES ({placeholders})",
            values,
        )
        conn.commit()
        conn.close()

    def test_expired_aware_timestamp_returns_410(self):
        expired = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._insert_link("gonez", expires_at=expired)
        self._insert_link("gonep", expires_at=expired, behavior_rule="password_protected", password_hash="hash")
        for path in ("/r/gonez?direct=true", "/p/gonep"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 410)
                self.assertIn(b"This link has expired.", response.data)
                self.assertNotEqual(response.headers.get("Location"), "/login")

    def test_inactive_link_does_not_send_anonymous_visitors_to_login(self):
        self._insert_link("dead", state="Inactive", auto_disabled=1)
        self._insert_link(
            "deadp",
            state="Inactive",
            auto_disabled=1,
            behavior_rule="password_protected",
            password_hash="hash",
        )
        for path in ("/r/dead?direct=true", "/p/deadp"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 410)
                self.assertIn(b"no longer active", response.data)
                self.assertNotEqual(response.headers.get("Location"), "/login")

    def test_invalid_ads_target_returns_410(self):
        self._insert_link("adlink")
        response = self.client.get("/ads/adlink?target=https://evil.example")
        self.assertEqual(response.status_code, 410)
        self.assertNotIn("/login", response.headers.get("Location", ""))

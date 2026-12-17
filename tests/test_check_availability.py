import hashlib
import os
import sqlite3
import tempfile
import unittest

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

import admin_panel
import app as app_module
import config
import database


class CheckAvailabilityTests(unittest.TestCase):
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
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("taken_user", "taken@example.com", "hash"),
        )
        conn.commit()
        conn.close()

    def tearDown(self):
        config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE = self.orig_dbs
        self.tmpdir.cleanup()

    def test_rejects_malformed_json_payloads_with_400(self):
        for payload in (None, ["list"], {"type": "username", "value": 123}, {"type": "email", "value": None}):
            resp = self.client.post("/check-availability", json=payload)
            self.assertEqual(resp.status_code, 400)
            self.assertFalse(resp.get_json()["available"])

    def test_username_and_email_availability(self):
        taken_u = self.client.post(
            "/check-availability",
            json={"type": "username", "value": "TAKEN_USER"},
        )
        self.assertEqual(taken_u.status_code, 200)
        self.assertFalse(taken_u.get_json()["available"])

        free_u = self.client.post(
            "/check-availability",
            json={"type": "username", "value": "fresh_user"},
        )
        self.assertEqual(free_u.status_code, 200)
        self.assertTrue(free_u.get_json()["available"])

        taken_e = self.client.post(
            "/check-availability",
            json={"type": "email", "value": "TAKEN@example.com"},
        )
        self.assertEqual(taken_e.status_code, 200)
        self.assertFalse(taken_e.get_json()["available"])

        free_e = self.client.post(
            "/check-availability",
            json={"type": "email", "value": "fresh@example.com"},
        )
        self.assertEqual(free_e.status_code, 200)
        self.assertTrue(free_e.get_json()["available"])


if __name__ == "__main__":
    unittest.main()

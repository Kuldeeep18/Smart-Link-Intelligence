
import hashlib
import os
import re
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
from routes.auth import generate_password_reset_token


class CsrfProtectionTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.orig_dbs = (
            config.DATABASE,
            database.DATABASE,
            app_module.DATABASE,
            admin_panel.DATABASE,
        )

        config.DATABASE = self.db_path
        database.DATABASE = self.db_path
        app_module.DATABASE = self.db_path
        admin_panel.DATABASE = self.db_path

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.flask_app.config["CSRF_ENABLED"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("alice", "alice@example.com", "hash"),
        )
        self.user_id = conn.execute(
            "SELECT id FROM users WHERE username = 'alice'"
        ).fetchone()[0]
        conn.commit()
        conn.close()

    def tearDown(self):
        (
            config.DATABASE,
            database.DATABASE,
            app_module.DATABASE,
            admin_panel.DATABASE,
        ) = self.orig_dbs
        self.tmpdir.cleanup()

    def test_session_cookie_flags_configured(self):
        self.assertEqual(self.flask_app.config["SESSION_COOKIE_SAMESITE"], "Lax")
        self.assertTrue(self.flask_app.config["SESSION_COOKIE_HTTPONLY"])

    def test_post_form_requires_valid_csrf_token(self):
        # Missing CSRF token -> 403
        bad = self.client.post(
            "/login",
            data={"username": "alice", "password": "wrong"},
        )
        self.assertEqual(bad.status_code, 403)

        # Fetch token from rendered form
        page = self.client.get("/login")
        self.assertEqual(page.status_code, 200)
        m = re.search(
            r'name="csrf_token"\s+value="([^"]+)"',
            page.data.decode("utf-8"),
        )
        self.assertIsNotNone(m)
        token = m.group(1)

        # Wrong token -> 403
        wrong = self.client.post(
            "/login",
            data={
                "username": "alice",
                "password": "wrong",
                "csrf_token": "tampered",
            },
        )
        self.assertEqual(wrong.status_code, 403)

        # Valid token passes CSRF check
        ok = self.client.post(
            "/login",
            data={
                "username": "alice",
                "password": "wrong",
                "csrf_token": token,
            },
        )
        self.assertEqual(ok.status_code, 200)

    def test_ajax_endpoints_require_x_csrftoken_header(self):
        missing = self.client.post("/chat", json={"message": "hello"})
        self.assertEqual(missing.status_code, 403)
        self.assertIn("CSRF", missing.get_json()["error"])

        page = self.client.get("/login")
        m = re.search(
            r'<meta name="csrf-token" content="([^"]+)"',
            page.data.decode("utf-8"),
        )
        self.assertIsNotNone(m)
        token = m.group(1)

        ok_chat = self.client.post(
            "/chat",
            json={"message": "hello"},
            headers={"X-CSRFToken": token},
        )
        self.assertEqual(ok_chat.status_code, 200)

        ok_avail = self.client.post(
            "/check-availability",
            json={"type": "username", "value": "alice"},
            headers={"X-CSRFToken": token},
        )
        self.assertEqual(ok_avail.status_code, 200)
        self.assertFalse(ok_avail.get_json()["available"])

    # ADDED: Verify the forgot-password form renders and accepts its CSRF token.
    def test_forgot_password_form_requires_and_accepts_csrf_token(self):
        page = self.client.get("/forgot-password")
        self.assertEqual(page.status_code, 200)

        html = page.data.decode("utf-8")
        match = re.search(
            r'name="csrf_token"\s+value="([^"]+)"',
            html,
        )
        self.assertIsNotNone(match)
        token = match.group(1)

        # Missing token must be rejected.
        missing = self.client.post(
            "/forgot-password",
            data={"email": "unknown@example.com"},
        )
        self.assertEqual(missing.status_code, 403)

        # Invalid token must be rejected.
        invalid = self.client.post(
            "/forgot-password",
            data={
                "email": "unknown@example.com",
                "csrf_token": "tampered",
            },
        )
        self.assertEqual(invalid.status_code, 403)

        # Rendered token must pass CSRF validation.
        valid = self.client.post(
            "/forgot-password",
            data={
                "email": "unknown@example.com",
                "csrf_token": token,
            },
        )
        self.assertEqual(valid.status_code, 302)

    # ADDED: Verify the reset-password form renders and accepts its CSRF token.
    def test_reset_password_form_requires_and_accepts_csrf_token(self):
        # Generate a valid reset token for the test user.
        user = {
            "id": self.user_id,
            "password_hash": "hash",
        }

        with self.flask_app.app_context():
            reset_token = generate_password_reset_token(user)

        page = self.client.get(f"/reset-password/{reset_token}")
        self.assertEqual(page.status_code, 200)

        html = page.data.decode("utf-8")
        match = re.search(
            r'name="csrf_token"\s+value="([^"]+)"',
            html,
        )
        self.assertIsNotNone(match)
        csrf_token = match.group(1)

        # Missing token must be rejected.
        missing = self.client.post(
            f"/reset-password/{reset_token}",
            data={
                "password": "weak",
                "confirm_password": "weak",
            },
        )
        self.assertEqual(missing.status_code, 403)

        # Invalid token must be rejected.
        invalid = self.client.post(
            f"/reset-password/{reset_token}",
            data={
                "password": "weak",
                "confirm_password": "weak",
                "csrf_token": "tampered",
            },
        )
        self.assertEqual(invalid.status_code, 403)

        # Rendered token must pass CSRF validation and reach password validation.
        valid = self.client.post(
            f"/reset-password/{reset_token}",
            data={
                "password": "weak",
                "confirm_password": "weak",
                "csrf_token": csrf_token,
            },
        )
        self.assertEqual(valid.status_code, 200)
        self.assertIn(
            b"Password must be at least 8 characters long",
            valid.data,
        )


if __name__ == "__main__":
    unittest.main()

"""Tests for session fixation, lifetime config, logout cleanup, and login error parity (#159)."""

import hashlib
import os
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import patch

from werkzeug.security import generate_password_hash

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

import admin_panel
import app as app_module
import config
import database


class SessionAuthHygieneTests(unittest.TestCase):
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

        self._orig_admin_password = os.environ.get("ADMIN_PASSWORD")
        os.environ["ADMIN_PASSWORD"] = "test-admin-secret"

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.flask_app.config["WTF_CSRF_ENABLED"] = False
        self.flask_app.config["CSRF_ENABLED"] = False
        self.client = self.flask_app.test_client()

        with self.flask_app.app_context():
            db = database.get_db()
            db.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                ("alice", "alice@example.com", generate_password_hash("StrongPass1!")),
            )
            db.commit()
            self.alice_id = db.execute(
                "SELECT id FROM users WHERE username = 'alice'"
            ).fetchone()["id"]

    def tearDown(self):
        if self._orig_admin_password is None:
            os.environ.pop("ADMIN_PASSWORD", None)
        else:
            os.environ["ADMIN_PASSWORD"] = self._orig_admin_password
        (
            config.DATABASE,
            database.DATABASE,
            app_module.DATABASE,
            admin_panel.DATABASE,
        ) = self.orig_dbs
        self.tmpdir.cleanup()

    def _seed_pre_auth_session(self, *, permanent=False):
        self.client.get("/login")
        with self.client.session_transaction() as sess:
            sess["_csrf_token"] = "pre-auth-csrf-token"
            sess["sid"] = "pre-auth-sid"
            sess["pre_auth_marker"] = "stale-value"
            sess.permanent = permanent
            return sess["_csrf_token"], sess["sid"]

    def test_signup_rotates_session_and_clears_pre_auth_keys(self):
        pre_csrf, pre_sid = self._seed_pre_auth_session(permanent=True)

        with patch("routes.auth.send_optional_email", return_value=False):
            resp = self.client.post(
                "/signup",
                data={
                    "username": "bob_new",
                    "email": "bob@example.com",
                    "password": "StrongPassword1!",
                    "confirm_password": "StrongPassword1!",
                    "terms": "on",
                },
            )
        self.assertEqual(resp.status_code, 302)

        with self.client.session_transaction() as sess:
            self.assertIn(config.USER_SESSION_KEY, sess)
            self.assertNotIn("pre_auth_marker", sess)
            self.assertNotEqual(sess.get("_csrf_token"), pre_csrf)
            self.assertNotEqual(sess.get("sid"), pre_sid)
            self.assertTrue(sess.get("_csrf_token"))
            self.assertTrue(sess.get("sid"))
            self.assertFalse(sess.permanent)

    def test_login_rotates_session_and_clears_pre_auth_keys(self):
        pre_csrf, pre_sid = self._seed_pre_auth_session(permanent=True)

        resp = self.client.post(
            "/login",
            data={"username": "alice", "password": "StrongPass1!"},
        )
        self.assertEqual(resp.status_code, 302)

        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get(config.USER_SESSION_KEY), self.alice_id)
            self.assertNotIn("pre_auth_marker", sess)
            self.assertNotEqual(sess.get("_csrf_token"), pre_csrf)
            self.assertNotEqual(sess.get("sid"), pre_sid)
            self.assertTrue(sess.get("_csrf_token"))
            self.assertTrue(sess.get("sid"))
            self.assertFalse(sess.permanent)

    def test_admin_login_rotates_session_and_clears_pre_auth_keys(self):
        pre_csrf, pre_sid = self._seed_pre_auth_session(permanent=True)

        resp = self.client.post(
            "/admin/login",
            data={"password": "test-admin-secret"},
        )
        self.assertEqual(resp.status_code, 302)

        with self.client.session_transaction() as sess:
            self.assertTrue(sess.get(config.ADMIN_SESSION_KEY))
            self.assertNotIn("pre_auth_marker", sess)
            self.assertNotEqual(sess.get("_csrf_token"), pre_csrf)
            self.assertNotEqual(sess.get("sid"), pre_sid)
            self.assertTrue(sess.get("_csrf_token"))
            self.assertTrue(sess.get("sid"))
            self.assertFalse(sess.permanent)

    def test_permanent_session_lifetime_configured_globally_not_mutated(self):
        self.assertEqual(
            config.FLASK_CONFIG["PERMANENT_SESSION_LIFETIME"],
            timedelta(days=30),
        )
        self.assertEqual(
            self.flask_app.permanent_session_lifetime,
            timedelta(days=30),
        )

        custom_lifetime = timedelta(days=7)
        self.flask_app.permanent_session_lifetime = custom_lifetime

        resp = self.client.post(
            "/login",
            data={
                "username": "alice",
                "password": "StrongPass1!",
                "remember_me": "on",
            },
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.flask_app.permanent_session_lifetime, custom_lifetime)

        with self.client.session_transaction() as sess:
            self.assertTrue(sess.permanent)

    def test_logout_clears_session_state_and_permanent_flag(self):
        self.client.post(
            "/login",
            data={
                "username": "alice",
                "password": "StrongPass1!",
                "remember_me": "on",
            },
        )
        with self.client.session_transaction() as sess:
            sess["custom_user_key"] = "should-be-cleared"
            self.assertTrue(sess.permanent)

        resp = self.client.get("/logout")
        self.assertEqual(resp.status_code, 302)

        with self.client.session_transaction() as sess:
            self.assertNotIn(config.USER_SESSION_KEY, sess)
            self.assertNotIn("_csrf_token", sess)
            self.assertNotIn("sid", sess)
            self.assertNotIn("custom_user_key", sess)
            self.assertFalse(sess.permanent)

    def test_admin_logout_clears_session_state(self):
        self.client.post(
            "/admin/login",
            data={"password": "test-admin-secret"},
        )
        with self.client.session_transaction() as sess:
            sess["custom_admin_key"] = "should-be-cleared"

        resp = self.client.get("/admin/logout")
        self.assertEqual(resp.status_code, 302)

        with self.client.session_transaction() as sess:
            self.assertNotIn(config.ADMIN_SESSION_KEY, sess)
            self.assertNotIn("_csrf_token", sess)
            self.assertNotIn("sid", sess)
            self.assertNotIn("custom_admin_key", sess)
            self.assertFalse(sess.permanent)

    def test_user_and_admin_sessions_stay_isolated_across_login_and_logout(self):
        # Log in as regular user, then also log in as admin in the same browser
        self.client.post(
            "/login",
            data={"username": "alice", "password": "StrongPass1!"},
        )
        self.client.post(
            "/admin/login",
            data={"password": "test-admin-secret"},
        )
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get(config.USER_SESSION_KEY), self.alice_id)
            self.assertTrue(sess.get(config.ADMIN_SESSION_KEY))

        # User logout keeps admin session intact
        self.client.get("/logout")
        with self.client.session_transaction() as sess:
            self.assertNotIn(config.USER_SESSION_KEY, sess)
            self.assertTrue(sess.get(config.ADMIN_SESSION_KEY))

        # Re-login as user keeps admin session intact
        self.client.post(
            "/login",
            data={"username": "alice", "password": "StrongPass1!"},
        )
        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get(config.USER_SESSION_KEY), self.alice_id)
            self.assertTrue(sess.get(config.ADMIN_SESSION_KEY))

        # Admin logout keeps regular user session intact
        self.client.get("/admin/logout")
        with self.client.session_transaction() as sess:
            self.assertNotIn(config.ADMIN_SESSION_KEY, sess)
            self.assertEqual(sess.get(config.USER_SESSION_KEY), self.alice_id)

    def test_login_returns_identical_generic_error_for_enumeration_cases(self):
        cases = [
            {"username": "unknown_user", "password": "SomePassword1!"},
            {"username": "nobody@example.com", "password": "SomePassword1!"},
            {"username": "alice", "password": "WrongPassword1!"},
            {"username": "alice@example.com", "password": "WrongPassword1!"},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                resp = self.client.post("/login", data=payload)
                self.assertEqual(resp.status_code, 200)
                body = resp.data.decode("utf-8")
                self.assertIn("Invalid username/email or password", body)
                self.assertNotIn("No account found", body)
                self.assertNotIn("Incorrect password", body)


if __name__ == "__main__":
    unittest.main()

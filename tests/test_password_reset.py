
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import app as app_module
import config
import database
from werkzeug.security import generate_password_hash


class TestPasswordReset(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.test_db = os.path.join(self.tmpdir.name, "test_password_reset.db")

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

        conn.execute(
            """
            INSERT INTO users (username, email, password_hash)
            VALUES (?, ?, ?)
            """,
            (
                "testuser",
                "test@example.com",
                generate_password_hash("OldPassword1!")
            )
        )

        conn.execute("""
         CREATE TABLE IF NOT EXISTS user_activity (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        activity_type TEXT NOT NULL,
        details TEXT,
        ip_address TEXT,
        timestamp TEXT DEFAULT (datetime('now')),
        FOREIGN KEY(user_id) REFERENCES users(id)
          )
       """)

        conn.commit()
        conn.close()

    def tearDown(self):
        config.DATABASE = self.orig_config_db
        database.DATABASE = self.orig_database_db
        app_module.DATABASE = self.orig_app_db

        self.tmpdir.cleanup()

    def test_registered_email_receives_reset_link(self):

        with patch("routes.auth.send_email") as mock_email:

            response = self.client.post(
                "/forgot-password",
                data={"email": "test@example.com"},
                follow_redirects=True
            )

            self.assertEqual(response.status_code, 200)

            self.assertIn(
                b"If an account exists for that email",
                response.data
            )

            mock_email.assert_called_once()

            self.assertTrue(
                mock_email.call_args.kwargs["mock_full_content"]
            )

            email_html = mock_email.call_args.args[2]

            self.assertIn("/reset-password/", email_html)

    def test_unknown_email_gets_same_response(self):

        with patch("routes.auth.send_email") as mock_email:

            response = self.client.post(
                "/forgot-password",
                data={"email": "unknown@example.com"},
                follow_redirects=True
            )

            self.assertEqual(response.status_code, 200)

            self.assertIn(
                b"If an account exists for that email",
                response.data
            )

            mock_email.assert_not_called()

    def test_password_reset_and_token_reuse(self):

        with patch("routes.auth.send_email") as mock_email:

            self.client.post(
                "/forgot-password",
                data={"email": "test@example.com"}
            )

            email_html = mock_email.call_args.args[2]

        match = re.search(
            r"/reset-password/([^\"'\s<]+)",
            email_html
        )

        self.assertIsNotNone(match)

        token = match.group(1)

        # Submit the new password
        response = self.client.post(
            f"/reset-password/{token}",
            data={
                "password": "NewPassword2!",
                "confirm_password": "NewPassword2!"
            }
        )

        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.location)

        # Old token must not work again
        response = self.client.get(
            f"/reset-password/{token}"
        )

        self.assertEqual(response.status_code, 302)
        self.assertIn("/forgot-password", response.location)

        # Old password must not work
        old_login = self.client.post(
            "/login",
            data={
                "username": "testuser",
                "password": "OldPassword1!"
            }
        )

        self.assertEqual(old_login.status_code, 200)
        self.assertIn(b"Incorrect password", old_login.data)

        # New password must work
        new_login = self.client.post(
            "/login",
            data={
                "username": "testuser",
                "password": "NewPassword2!"
            }
        )

        self.assertEqual(new_login.status_code, 302)


if __name__ == "__main__":
    unittest.main()

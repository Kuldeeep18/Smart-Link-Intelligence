"""Route tests for the ad grid position parsed in `routes/ads.py::submit_ad` (#80)."""

import hashlib
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timedelta, timezone

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1, dklen
    )

import admin_panel
import app as app_module
import config
import database

VALID_AD = {
    "ad_type": "custom",
    "title": "Spring sale",
    "description": "Fresh offers for returning visitors.",
    "cta_text": "Shop now",
    "cta_url": "https://example.com/sale",
}


class AdGridPositionValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"

        for module in (database, admin_panel, config, app_module):
            patcher = patch.object(module, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        elite_pro_expiry = (
            datetime.now(timezone.utc) + timedelta(days=30)
        ).isoformat()

        conn.execute(
            """
            INSERT INTO users
            (username, email, password_hash, membership_tier, premium_expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "alice",
                "alice@example.com",
                "hash",
                "elite_pro",
                elite_pro_expiry,
            ),
        )
        self.user_id = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        conn.commit()
        conn.close()

    def _login(self):
        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
            sess["username"] = "alice"

    def _submit(self, grid_position):
        payload = dict(VALID_AD)
        payload["grid_position"] = grid_position
        return self.client.post("/create-ad/submit", data=payload, follow_redirects=False)

    def _messages(self):
        with self.client.session_transaction() as sess:
            return [message for _category, message in sess.get("_flashes", [])]

    def _stored_grid_positions(self):
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute("SELECT grid_position FROM personalized_ads WHERE user_id = ?", (self.user_id,)).fetchall()
        conn.close()
        return [row[0] for row in rows]

    def test_non_numeric_grid_position_redirects_instead_of_raising(self):
        self._login()

        for value in ("", "abc", "1.5"):
            with self.subTest(grid_position=value):
                response = self._submit(value)

                self.assertEqual(response.status_code, 302)
                self.assertIn("Invalid grid position selected", self._messages())

        self.assertEqual(self._stored_grid_positions(), [])

    def test_out_of_range_grid_position_is_rejected(self):
        self._login()

        for value in ("0", "4", "-1", "99"):
            with self.subTest(grid_position=value):
                response = self._submit(value)

                self.assertEqual(response.status_code, 302)
                self.assertIn("Invalid grid position selected", self._messages())

        self.assertEqual(self._stored_grid_positions(), [])

    def test_valid_grid_position_is_saved(self):
        self._login()

        response = self._submit("2")

        self.assertEqual(response.status_code, 302)
        self.assertNotIn("Invalid grid position selected", self._messages())
        self.assertEqual(self._stored_grid_positions(), [2])

    def test_missing_grid_position_falls_back_to_the_first_slot(self):
        self._login()

        response = self.client.post("/create-ad/submit", data=dict(VALID_AD), follow_redirects=False)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._stored_grid_positions(), [1])


if __name__ == "__main__":
    unittest.main()

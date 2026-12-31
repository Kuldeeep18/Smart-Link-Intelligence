"""Regression coverage for issue #21 image uploads and form number validation."""

import hashlib
from io import BytesIO
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image
from werkzeug.datastructures import FileStorage

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1, dklen
    )

import admin_panel
import app as app_module
import config
import database
import routes.ads as ads


AD_FORM = {
    "ad_type": "image",
    "title": "A new product",
    "description": "Try our new product.",
    "cta_text": "Visit",
    "cta_url": "https://example.com",
    "grid_position": "1",
}

SECURITY_FORM = {
    "profile_name": "Default copied",
    "requests_per_ip_per_minute": "60",
    "requests_per_ip_per_hour": "1000",
    "requests_per_link_per_minute": "500",
    "burst_threshold": "100",
    "suspicious_threshold": "10",
    "ddos_threshold": "50",
    "rapid_click_limit": "0.1",
    "health_kill_switch": "20",
    "detection_window_minutes": "5",
}


def make_image(size=(32, 32), format="PNG"):
    data = BytesIO()
    Image.new("RGB", size, "white").save(data, format=format)
    return data.getvalue()


class UploadedAdImageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "test.db")
        self.upload_path = os.path.join(self.tmp.name, "uploads")
        for module in (database, admin_panel, config, app_module):
            patcher = patch.object(module, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.app = app_module.create_app()
        self.app.config.update(TESTING=True, UPLOAD_FOLDER=self.upload_path)
        self.client = self.app.test_client()
        conn = sqlite3.connect(self.db_path)
        # Security profile storage is initialized separately in some deployments;
        # create the minimal fixture needed to test validation before any writes.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                profile_name TEXT NOT NULL,
                requests_per_ip_per_minute INTEGER DEFAULT 60,
                requests_per_ip_per_hour INTEGER DEFAULT 1000,
                requests_per_link_per_minute INTEGER DEFAULT 500,
                burst_threshold INTEGER DEFAULT 100,
                suspicious_threshold INTEGER DEFAULT 10,
                ddos_threshold INTEGER DEFAULT 50,
                rapid_click_limit REAL DEFAULT 0.1,
                health_kill_switch INTEGER DEFAULT 20,
                detection_window_minutes INTEGER DEFAULT 5,
                is_default INTEGER DEFAULT 0
            )
        """)
        conn.execute(
            """
            INSERT INTO users (
                username, email, password_hash, membership_tier, premium_expires_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                "alice",
                "alice@example.com",
                "hash",
                "elite_pro",
                "2099-12-31T23:59:59+00:00",
            ),
        )
        self.user_id = conn.execute(
            "SELECT id FROM users WHERE username = 'alice'"
        ).fetchone()[0]
        conn.commit()
        conn.close()
        with self.client.session_transaction() as session:
            session["uid"] = self.user_id
            session["username"] = "alice"

    def _submit(self, filename, contents, **fields):
        data = dict(AD_FORM, **fields)
        data["ad_image"] = (BytesIO(contents), filename)
        return self.client.post("/create-ad/submit", data=data, follow_redirects=False)

    def _flash_messages(self):
        with self.client.session_transaction() as session:
            messages = [message for _, message in session.pop("_flashes", [])]
        return messages

    def _saved_images(self):
        return os.listdir(self.upload_path) if os.path.isdir(self.upload_path) else []

    def _ad_count(self):
        conn = sqlite3.connect(self.db_path)
        count = conn.execute(
            "SELECT COUNT(*) FROM personalized_ads WHERE user_id = ?",
            (self.user_id,),
        ).fetchone()[0]
        conn.close()
        return count

    def test_invalid_extensions_rejected_without_file_or_row(self):
        for filename in ("picture.txt", "attack.svg", "picture", "picture.exe"):
            with self.subTest(filename=filename):
                response = self._submit(filename, b"not an image")
                self.assertEqual(response.status_code, 302)
                self.assertTrue(any("Unsupported image type" in m for m in self._flash_messages()))
                self.assertEqual(self._saved_images(), [])
                self.assertEqual(self._ad_count(), 0)

    def test_corrupt_image_rejected_with_clear_flash(self):
        response = self._submit("picture.png", b"not an image")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(any("Invalid or corrupt image" in m for m in self._flash_messages()))
        self.assertEqual(self._saved_images(), [])
        self.assertEqual(self._ad_count(), 0)

    def test_mismatched_image_content_and_extension_rejected(self):
        response = self._submit("picture.png", make_image(format="JPEG"))
        self.assertEqual(response.status_code, 302)
        self.assertTrue(any("do not match" in m for m in self._flash_messages()))
        self.assertEqual(self._saved_images(), [])
        self.assertEqual(self._ad_count(), 0)

    def test_oversized_dimensions_rejected(self):
        for size in ((801, 100), (200, 601)):
            with self.subTest(size=size):
                response = self._submit("picture.png", make_image(size))
                self.assertEqual(response.status_code, 302)
                self.assertTrue(any("800x600" in m for m in self._flash_messages()))
                self.assertEqual(self._saved_images(), [])
                self.assertEqual(self._ad_count(), 0)

    def test_valid_image_is_saved_and_ad_created(self):
        content = make_image((800, 600))
        response = self._submit("PICTURE.PNG", content)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self._ad_count(), 1)
        images = self._saved_images()
        self.assertEqual(len(images), 1)
        self.assertTrue(images[0].endswith("_PICTURE.PNG"))
        with open(os.path.join(self.upload_path, images[0]), "rb") as uploaded:
            self.assertEqual(uploaded.read(), content)

    def test_valid_jpeg_and_gif_are_accepted(self):
        for filename, format in (("pic.jpg", "JPEG"), ("animation.gif", "GIF")):
            with self.subTest(filename=filename):
                response = self._submit(filename, make_image(format=format))
                self.assertEqual(response.status_code, 302)
                self.assertTrue(self._flash_messages()[-1].startswith("🎉"))
        self.assertEqual(self._ad_count(), 2)

    def test_individual_file_size_is_checked_before_save(self):
        content = make_image()
        with self.app.app_context():
            self.app.config["MAX_CONTENT_LENGTH"] = len(content) - 1
            file = FileStorage(stream=BytesIO(content), filename="picture.png")
            with self.assertRaisesRegex(ValueError, "maximum allowed upload size"):
                ads.process_and_save_image(file, self.user_id)
        self.assertEqual(self._saved_images(), [])
        self.assertEqual(self._ad_count(), 0)

    def test_flask_request_limit_returns_friendly_flash(self):
        content = make_image()
        self.app.config["MAX_CONTENT_LENGTH"] = len(content)
        response = self._submit("picture.png", content)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(any(
            "maximum allowed upload size" in m for m in self._flash_messages()
        ))
        self.assertEqual(self._saved_images(), [])
        self.assertEqual(self._ad_count(), 0)

    def test_invalid_grid_position_returns_flash_not_500(self):
        response = self._submit("picture.png", make_image(), grid_position="hello")
        self.assertEqual(response.status_code, 302)
        self.assertIn("Invalid grid position selected", self._flash_messages())
        self.assertEqual(self._saved_images(), [])
        self.assertEqual(self._ad_count(), 0)

    def test_invalid_profile_create_and_update_do_not_write(self):
        bad = dict(SECURITY_FORM, requests_per_ip_per_minute="nope")
        response = self.client.post("/ddos-protection/security-profiles/create", data=bad)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(any("valid integer" in m for m in self._flash_messages()))
        conn = sqlite3.connect(self.db_path)
        self.assertEqual(conn.execute(
            "SELECT COUNT(*) FROM security_profiles WHERE user_id = ?",
            (self.user_id,),
        ).fetchone()[0], 0)
        conn.execute(
            "INSERT INTO security_profiles (user_id, profile_name) VALUES (?, ?)",
            (self.user_id, "original"),
        )
        profile_id = conn.execute(
            "SELECT id FROM security_profiles WHERE user_id = ?",
            (self.user_id,),
        ).fetchone()[0]
        conn.commit()
        conn.close()

        bad_float = dict(SECURITY_FORM, rapid_click_limit="invalid")
        response = self.client.post(
            f"/ddos-protection/security-profiles/update/{profile_id}",
            data=bad_float,
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(any("valid number" in m for m in self._flash_messages()))
        conn = sqlite3.connect(self.db_path)
        name = conn.execute(
            "SELECT profile_name FROM security_profiles WHERE id = ?",
            (profile_id,),
        ).fetchone()[0]
        conn.close()
        self.assertEqual(name, "original")


if __name__ == "__main__":
    unittest.main()

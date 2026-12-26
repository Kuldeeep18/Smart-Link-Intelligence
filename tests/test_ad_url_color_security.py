"""Security regression tests for ad URL/hex color validation and safe window.open (#160)."""

import hashlib
import os
import re
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1, dklen
    )

import admin_panel
import app as app_module
import config
import database
import utils


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class HexAndUrlHelperTests(unittest.TestCase):
    def test_valid_hex_colors_accepted(self):
        for color in ("#000000", "#ffffff", "#667EEA", "#1a2b3c"):
            with self.subTest(color=color):
                self.assertTrue(utils.is_valid_hex_color(color))

    def test_invalid_hex_colors_rejected(self):
        for color in (
            "",
            None,
            "#fff",
            "667eea",
            "#667eeaz",
            "#ffffff\n",
            "red",
            "#fff; background-image: url(https://evil.example)",
            "#111111; color: red",
            "rgb(0, 0, 0)",
        ):
            with self.subTest(color=color):
                self.assertFalse(utils.is_valid_hex_color(color))


class AdCreationAndTemplateSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test_160.db"

        for module in (database, admin_panel, config, app_module):
            patcher = patch.object(module, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier) VALUES (?, ?, ?, ?)",
            ("alice", "alice@example.com", "hash", "elite_pro"),
        )
        self.user_id = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (self.user_id, "adtest", "https://example.com/target", None, None, "2026-01-01"),
        )
        conn.commit()
        conn.close()

    def _login_user(self):
        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
            sess["username"] = "alice"

    def _login_admin(self):
        with self.client.session_transaction() as sess:
            sess[admin_panel.ADMIN_SESSION_KEY] = True

    def _ad_count(self):
        conn = sqlite3.connect(self.db_path)
        count = conn.execute("SELECT COUNT(*) FROM personalized_ads").fetchone()[0]
        conn.close()
        return count

    def test_create_ad_for_user_rejects_non_http_cta_url(self):
        self._login_admin()
        for bad_url in (
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "ftp://example.com/ad",
            "https://",
        ):
            with self.subTest(bad_url=bad_url):
                resp = self.client.post(
                    f"/admin/ads/create-for-user/{self.user_id}",
                    data={
                        "title": "Offer",
                        "description": "Promo text",
                        "cta_text": "Open",
                        "cta_url": bad_url,
                        "grid_position": "1",
                    },
                )
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(self._ad_count(), 0)

    def test_all_three_ad_endpoints_reject_invalid_hex_colors(self):
        bad_color = "#fff; background-image: url(https://evil.example)"

        # 1. User /create-ad/submit
        self._login_user()
        resp_user = self.client.post(
            "/create-ad/submit",
            data={
                "ad_type": "custom",
                "title": "User Ad",
                "description": "Desc",
                "cta_text": "Go",
                "cta_url": "https://example.com",
                "grid_position": "1",
                "background_color": bad_color,
                "text_color": "#ffffff",
            },
            follow_redirects=False,
        )
        self.assertEqual(resp_user.status_code, 302)
        self.assertEqual(self._ad_count(), 0)

        # 2. Admin /admin/ads/create-for-user/<id>
        self._login_admin()
        resp_for_user = self.client.post(
            f"/admin/ads/create-for-user/{self.user_id}",
            data={
                "title": "Admin For User",
                "description": "Desc",
                "cta_text": "Go",
                "cta_url": "https://example.com",
                "grid_position": "1",
                "background_color": "#667eea",
                "text_color": bad_color,
            },
        )
        self.assertEqual(resp_for_user.status_code, 200)
        self.assertEqual(self._ad_count(), 0)

        # 3. Admin /admin/ads/create
        resp_admin = self.client.post(
            "/admin/ads/create",
            data={
                "user_id": str(self.user_id),
                "ad_type": "custom",
                "title": "Admin Ad",
                "description": "Desc",
                "cta_text": "Go",
                "cta_url": "https://example.com",
                "grid_position": "1",
                "background_color": bad_color,
                "text_color": "#112233",
            },
        )
        self.assertEqual(resp_admin.status_code, 200)
        self.assertEqual(self._ad_count(), 0)

    def test_valid_hex_colors_and_http_url_save_across_endpoints(self):
        self._login_admin()
        resp = self.client.post(
            f"/admin/ads/create-for-user/{self.user_id}",
            data={
                "title": "Clean Promo",
                "description": "Valid hex colors",
                "cta_text": "Visit",
                "cta_url": "https://example.com/offer",
                "grid_position": "2",
                "background_color": "#123456",
                "text_color": "#abcdef",
            },
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self._ad_count(), 1)

    def test_ads_html_avoids_inline_onclick_cta_and_hardens_window_open(self):
        conn = sqlite3.connect(self.db_path)
        for pos in (1, 2, 3):
            conn.execute(
                """
                INSERT INTO personalized_ads
                    (user_id, title, description, cta_text, cta_url, grid_position, ad_type, image_filename, is_active)
                VALUES (?, ?, ?, ?, ?, ?, 'image', ?, 1)
                """,
                (
                    self.user_id,
                    f"Img {pos}",
                    "Desc",
                    "Click",
                    "https://example.com/promo');alert(1);//",
                    pos,
                    f"img_{pos}.png",
                ),
            )
        conn.commit()
        conn.close()

        resp = self.client.get("/ads/adtest?target=https://example.com/target")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        self.assertNotIn("onclick=\"window.open(", html)
        self.assertIn('data-cta-url="https://example.com/promo&#39;);alert(1);//"', html)

        # Every window.open(..., '_blank', ...) in ads.html and index.html must pass noopener,noreferrer
        for rel_path in ("templates/ads.html", "templates/index.html"):
            with open(os.path.join(REPO_ROOT, rel_path), encoding="utf-8") as fh:
                content = fh.read()
            calls = re.findall(r"window\.open\([^)]*\)", content)
            self.assertTrue(calls, f"expected window.open call in {rel_path}")
            for call in calls:
                self.assertIn("noopener,noreferrer", call, f"{rel_path} missing noopener,noreferrer: {call}")


if __name__ == "__main__":
    unittest.main()

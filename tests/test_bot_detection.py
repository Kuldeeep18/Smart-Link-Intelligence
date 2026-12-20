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
from routes.links import detect_ua_referrer, is_preview_bot


class BotDetectionAndReferrerTests(unittest.TestCase):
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
            ("alice", "alice@example.com", "hash"),
        )
        user_id = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        conn.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at) VALUES (?, ?, ?, datetime('now'))",
            (user_id, "bot1", "https://example.com"),
        )
        self.link_id = conn.execute("SELECT id FROM links WHERE code = 'bot1'").fetchone()[0]
        conn.commit()
        conn.close()

    def tearDown(self):
        config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE = self.orig_dbs
        self.tmpdir.cleanup()

    def test_in_app_browsers_not_classified_as_bots(self):
        self.assertFalse(is_preview_bot("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) [LinkedInApp]"))
        self.assertFalse(is_preview_bot("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Twitter for iPhone"))
        self.assertFalse(is_preview_bot("Mozilla/5.0 (Linux; Android 13; Cubot Note 21 Build/TP1A; wv)"))
        self.assertTrue(is_preview_bot("facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"))
        self.assertTrue(is_preview_bot("Twitterbot/1.0"))
        self.assertTrue(is_preview_bot("LinkedInBot/1.0 (compatible; Mozilla/5.0)"))
        self.assertTrue(is_preview_bot("TelegramBot (like TwitterBot)"))
        self.assertTrue(is_preview_bot("WhatsApp/2.23.20.0 A"))

    def test_android_webview_referrer_attribution(self):
        ig_ua = "Mozilla/5.0 (Linux; Android 13; Pixel 7; wv) AppleWebKit/537.36 Instagram 302.0"
        fb_ua = "Mozilla/5.0 (Linux; Android 13; Pixel 7; wv) AppleWebKit/537.36 [FBAN/EMA;FBAV/380.0;]"
        generic_wv = "Mozilla/5.0 (Linux; Android 13; Pixel 7; wv) AppleWebKit/537.36 Chrome/118.0"
        wa_ua = "Mozilla/5.0 (Linux; Android 13; Pixel 7) WhatsApp/2.23"

        self.assertEqual(detect_ua_referrer(ig_ua), "Instagram")
        self.assertEqual(detect_ua_referrer(fb_ua), "Facebook")
        self.assertEqual(detect_ua_referrer(generic_wv), "")
        self.assertEqual(detect_ua_referrer(wa_ua), "WhatsApp")

    def test_redirect_records_in_app_browser_visit_and_skips_crawler(self):
        # In-app browser click from LinkedInApp is recorded with LinkedIn referrer
        resp = self.client.get(
            "/r/bot1",
            headers={"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) [LinkedInApp]"},
        )
        self.assertEqual(resp.status_code, 302)

        # Link-preview bot is NOT recorded
        resp_bot = self.client.get(
            "/r/bot1",
            headers={"User-Agent": "LinkedInBot/1.0 (compatible; Mozilla/5.0)"},
        )
        self.assertEqual(resp_bot.status_code, 200)

        conn = sqlite3.connect(self.db_path)
        rows = conn.execute(
            "SELECT referrer FROM visits WHERE link_id = ?",
            (self.link_id,),
        ).fetchall()
        conn.close()
        self.assertEqual(rows, [("LinkedIn",)])


if __name__ == "__main__":
    unittest.main()

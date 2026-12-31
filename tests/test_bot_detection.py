import hashlib
import os
import sqlite3
import tempfile
import unittest

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

from datetime import timedelta
from unittest.mock import patch

import admin_panel
import app as app_module
import config
import database
from routes.links import detect_ua_referrer, is_preview_bot
from utils import utcnow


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

    def test_preview_and_crawler_skip_geo_isp_session_and_ddos_rate_limit(self):
        ddos = self.flask_app.extensions["ddos"]
        requests_to_test = [
            ("/r/bot1?preview=1", {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"}),
            ("/r/bot1", {"User-Agent": "LinkedInBot/1.0 (compatible; Mozilla/5.0)"}),
        ]

        for path, headers in requests_to_test:
            with self.subTest(path=path, headers=headers):
                with (
                    patch("routes.links.detect_region") as mock_region,
                    patch("routes.links.get_detailed_location") as mock_loc,
                    patch("routes.links.get_isp_info") as mock_isp,
                    patch("routes.links._ddos_protection_response") as mock_ddos,
                    patch("routes.links.classify_behavior") as mock_classify,
                    patch("routes.links.detect_suspicious") as mock_suspicious,
                    patch("routes.links.decide_target") as mock_target,
                    patch("routes.links.ensure_session") as mock_session,
                    patch.object(ddos, "check_rate_limit") as mock_rate,
                ):
                    resp = self.client.get(path, headers=headers)

                self.assertEqual(resp.status_code, 200)
                self.assertIn(b"https://example.com", resp.data)
                mock_region.assert_not_called()
                mock_loc.assert_not_called()
                mock_isp.assert_not_called()
                mock_ddos.assert_not_called()
                mock_classify.assert_not_called()
                mock_suspicious.assert_not_called()
                mock_target.assert_not_called()
                mock_session.assert_not_called()
                mock_rate.assert_not_called()

        conn = sqlite3.connect(self.db_path)
        count = conn.execute(
            "SELECT COUNT(*) FROM visits WHERE link_id = ?",
            (self.link_id,),
        ).fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

    def test_preview_respects_hard_disabled_inactive_and_password_guards(self):
        conn = sqlite3.connect(self.db_path)
        free_uid = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        pro_uid = conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier, is_premium, premium_expires_at) "
            "VALUES ('pro', 'pro@example.com', 'hash', 'elite_pro', 1, ?)",
            ((utcnow() + timedelta(days=30)).isoformat(),),
        ).lastrowid
        recent_ts = utcnow().isoformat()
        expired_ts = (utcnow() - timedelta(hours=2)).isoformat()
        conn.executemany(
            "INSERT INTO links (user_id, code, primary_url, state, auto_disabled, protection_level, ddos_detected_at, password_hash, created_at) "
            "VALUES (?, ?, 'https://example.com', ?, ?, ?, ?, ?, datetime('now'))",
            [
                (free_uid, "freeinact", "Inactive", 1, 5, recent_ts, None),
                (free_uid, "freedecay", "Inactive", 0, 0, None, None),
                (free_uid, "pwlink", "Active", 0, 0, None, "scrypt$dummyhash"),
                (pro_uid, "prodis", "Inactive", 1, 5, recent_ts, None),
                (pro_uid, "protemp", "Active", 0, 4, recent_ts, None),
                (pro_uid, "protempexp", "Active", 0, 4, expired_ts, None),
            ],
        )
        conn.commit()
        conn.close()

        with (
            patch("routes.links.detect_region") as mock_region,
            patch("routes.links.get_detailed_location") as mock_loc,
            patch("routes.links.get_isp_info") as mock_isp,
            patch("routes.links._ddos_protection_response") as mock_ddos,
        ):
            r_free_inact = self.client.get("/r/freeinact?preview=1")
            self.assertEqual(r_free_inact.status_code, 410)

            r_free_decay = self.client.get("/r/freedecay?preview=1")
            self.assertEqual(r_free_decay.status_code, 200)
            self.assertIn(b"https://example.com", r_free_decay.data)

            r_pw = self.client.get("/r/pwlink?preview=1")
            self.assertEqual(r_pw.status_code, 302)
            self.assertIn("/p/pwlink", r_pw.headers["Location"])

            r_pro_dis = self.client.get("/r/prodis?preview=1")
            self.assertEqual(r_pro_dis.status_code, 403)
            self.assertIn(b"Link Disabled", r_pro_dis.data)

            r_pro_temp = self.client.get("/r/protemp?preview=1")
            self.assertEqual(r_pro_temp.status_code, 403)
            self.assertIn(b"Temporarily Unavailable", r_pro_temp.data)

            r_pro_temp_exp = self.client.get("/r/protempexp?preview=1")
            self.assertEqual(r_pro_temp_exp.status_code, 200)
            self.assertIn(b"https://example.com", r_pro_temp_exp.data)

            mock_region.assert_not_called()
            mock_loc.assert_not_called()
            mock_isp.assert_not_called()
            mock_ddos.assert_not_called()


if __name__ == "__main__":
    unittest.main()

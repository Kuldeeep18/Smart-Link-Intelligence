"""Security regression tests for /ads/<code> open redirect/XSS and Excel HTML export (#18)."""

import json
import os
import re
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import quote
from contextlib import closing
from flask import Flask, g, session
import routes.ads as ads

import admin_panel
import database
from routes import auth, links, main


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class UrlValidationHelperTests(unittest.TestCase):
    def test_valid_http_and_https_urls_accepted(self):
        for url in (
            "https://example.com",
            "http://example.com/path?a=1&b=2#frag",
            "https://sub.example.org:8443/page",
            "HTTP://EXAMPLE.COM/upper",
        ):
            with self.subTest(url=url):
                self.assertTrue(links._is_valid_http_url(url))

    def test_non_http_and_malformed_urls_rejected(self):
        for url in (
            "",
            None,
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "ftp://example.com/file",
            "//evil.example/path",
            "/relative/path",
            "https://",
            " https://example.com",
            "https://example.com\nSet-Cookie: a=1",
            "https://example.com\r\n",
        ):
            with self.subTest(url=url):
                self.assertFalse(links._is_valid_http_url(url))


class AdsInterstitialAndExcelExportSecurityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db_path = os.path.join(temp.name, "security_18.db")
        self.start_patch(patch.object(database, "DATABASE", db_path))
        database.ensure_db()

        with closing(sqlite3.connect(db_path)) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS personalized_ads (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    title TEXT,
                    description TEXT,
                    image_path TEXT,
                    cta_text TEXT,
                    cta_url TEXT,
                    grid_position INTEGER,
                    is_active INTEGER DEFAULT 1
                );
                CREATE TABLE IF NOT EXISTS ad_display_assignments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ad_id INTEGER,
                    target_user_id INTEGER
                );
                INSERT INTO users (id, username, password_hash)
                    VALUES (1, 'owner', 'hash');
                INSERT INTO links (id, user_id, code, primary_url, returning_url, cta_url, created_at)
                    VALUES
                        (1, 1, 'demo1',
                         'https://example.com/primary',
                         'https://example.com/returning',
                         'https://example.com/cta?x=1&y="quoted"</script>',
                         '2026-01-01'),
                        (2, 1, 'other2',
                         'https://other.example.com/dest',
                         NULL,
                         NULL,
                         '2026-01-01'),
                        (3, 1, 'badscheme',
                         'javascript:alert(1)',
                         NULL,
                         NULL,
                         '2026-01-01');
            """)
            db.commit()

        self.db_path = db_path
        app = Flask(
            __name__,
            template_folder=os.path.join(REPO_ROOT, "templates"),
            static_folder=os.path.join(REPO_ROOT, "static"),
        )
        app.config.update(TESTING=True, SECRET_KEY="test-secret-18")
        app.register_blueprint(links.links_bp)
        app.register_blueprint(auth.auth_bp)
        app.register_blueprint(main.main_bp)
        app.register_blueprint(ads.ads_bp)
        app.teardown_appcontext(database.close_db)

        @app.before_request
        def load_user():
            uid = session.get("uid")
            g.user = database.query_db(
                "SELECT * FROM users WHERE id = ?", [uid], one=True
            ) if uid else None

        self.start_patch(patch.object(admin_panel, "track_ad_impression"))
        self.start_patch(patch.object(admin_panel, "track_user_activity"))
        self.start_patch(patch.object(admin_panel, "log_admin_activity"))
        self.client = app.test_client()
        self.authenticate_owner()

    def start_patch(self, patcher):
        mock = patcher.start()
        self.addCleanup(patcher.stop)
        return mock

    def authenticate_owner(self):
        with self.client.session_transaction() as state:
            state["uid"] = 1

    # --- /ads/<code> open redirect & reflected XSS tests ---

    def test_ads_allows_configured_primary_returning_and_cta_urls(self):
        for target in (
            "https://example.com/primary",
            "https://example.com/returning",
            'https://example.com/cta?x=1&y="quoted"</script>',
        ):
            with self.subTest(target=target):
                resp = self.client.get(f"/ads/demo1?target={quote(target, safe='')}")
                self.assertEqual(resp.status_code, 200)
                body = resp.get_data(as_text=True)
                match = re.search(r"const originalUrl = (.+?);", body)
                self.assertIsNotNone(match, "originalUrl assignment missing in ads.html")
                decoded = json.loads(match.group(1))
                self.assertEqual(decoded, target)
                # Ensure no raw </script> breakout is emitted inside the script block
                self.assertNotIn('</script>";', body)
                self.assertNotIn('y="quoted"</script>', body)

    def test_ads_rejects_external_open_redirect_target(self):
        with patch.object(admin_panel, "track_ad_impression") as track_mock:
            resp = self.client.get("/ads/demo1?target=https://evil.example/phish")
        self.assertEqual(resp.status_code, 410)
        self.assertIn(b"unavailable", resp.data)
        self.assertNotIn(b"evil.example", resp.data)
        track_mock.assert_not_called()

    def test_ads_rejects_cross_link_target(self):
        resp = self.client.get(
            f"/ads/demo1?target={quote('https://other.example.com/dest', safe='')}"
        )
        self.assertEqual(resp.status_code, 410)
        self.assertIn(b"unavailable", resp.data)

    def test_ads_rejects_xss_and_non_http_targets(self):
        payloads = [
            "javascript:alert(1)",
            'https://example.com/primary";alert(1);//',
            'https://example.com/primary</script><script>alert(1)</script>',
            "data:text/html,<script>alert(1)</script>",
            "//evil.example/redirect",
        ]
        for payload in payloads:
            with self.subTest(payload=payload):
                resp = self.client.get(f"/ads/demo1?target={quote(payload, safe='')}")
                self.assertEqual(resp.status_code, 410)
                self.assertIn(b"unavailable", resp.data)
                self.assertNotIn(b"alert(1)", resp.data)

    def test_ads_rejects_non_http_scheme_even_if_stored_on_link(self):
        resp = self.client.get(
            f"/ads/badscheme?target={quote('javascript:alert(1)', safe='')}"
        )
        self.assertEqual(resp.status_code, 410)
        self.assertIn(b"unavailable", resp.data)

    # --- Issue #207: Ads interstitial security tests ---

    def test_ads_rejects_expired_link(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute(
                "UPDATE links SET expires_at = ? WHERE code = ?",
                ("2000-01-01T00:00:00", "demo1"),
            )
            db.commit()

        with patch.object(admin_panel, "track_ad_impression") as track_mock:
            resp = self.client.get(
                f"/ads/demo1?target={quote('https://example.com/primary', safe='')}"
            )

        self.assertEqual(resp.status_code, 410)
        track_mock.assert_not_called()

    def test_ads_rejects_link_at_max_click_limit(self):
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute(
                "UPDATE links SET max_clicks = ? WHERE code = ?",
                (0, "demo1"),
            )
            db.commit()

        with patch.object(admin_panel, "track_ad_impression") as track_mock:
            resp = self.client.get(
                f"/ads/demo1?target={quote('https://example.com/primary', safe='')}"
            )

        self.assertEqual(resp.status_code, 410)
        track_mock.assert_not_called()

    def test_ads_blocks_ddos_protected_link(self):
        with patch.object(
            links,
            "_ddos_protection_response",
            return_value=("DDoS protection active", 403),
        ) as ddos_mock:
            with patch.object(admin_panel, "track_ad_impression") as track_mock:
                resp = self.client.get(
                    f"/ads/demo1?target={quote('https://example.com/primary', safe='')}"
                )

        self.assertEqual(resp.status_code, 403)
        ddos_mock.assert_called_once()
        track_mock.assert_not_called()

    def test_elite_pro_owner_bypasses_ads(self):
        with patch.object(
            links, "_ddos_protection_response", return_value=None
        ):
            with patch.object(
                links, "get_effective_tier", return_value="elite_pro"
            ):
                with patch.object(
                    admin_panel, "track_ad_impression"
                ) as track_mock:
                    resp = self.client.get(
                        f"/ads/demo1?target={quote('https://example.com/primary', safe='')}"
                    )

        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.location, "https://example.com/primary")
        track_mock.assert_not_called()


    # --- Excel HTML export escaping tests ---

    def test_excel_export_escapes_all_dynamic_html_fields(self):
        xss_code = "<b>code&\"x\""
        xss_url = 'https://example.com/?a=1&b="><script>alert(1)</script>'
        xss_ts = "<script>t</script>2026"
        xss_ip = '<img src=x onerror="alert(2)">'
        xss_country = "<svg/onload=alert(3)>"
        xss_city = "O'Brien & <Sons>"
        xss_browser = 'Chrome" /><script>alert(4)</script>'
        xss_isp = "<script>isp()</script>"

        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute(
                """
                INSERT INTO links (id, user_id, code, primary_url, created_at)
                VALUES (10, 1, ?, ?, '2026-01-01')
                """,
                (xss_code, xss_url),
            )
            db.execute(
                """
                INSERT INTO visits (
                    link_id, session_id, ip_hash, ts, ip_address,
                    country, city, browser, isp, latitude, longitude
                )
                VALUES (10, 's1', 'h1', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    xss_ts,
                    xss_ip,
                    xss_country,
                    xss_city,
                    xss_browser,
                    xss_isp,
                    "12.34<b>",
                    "56.78</b>",
                ),
            )
            db.commit()

        self.authenticate_owner()
        resp = self.client.get(f"/links/{quote(xss_code, safe='')}/export-excel")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)

        # No unescaped dangerous tags or attributes anywhere in exported HTML
        for raw in (
            "<script>",
            "<img ",
            "<svg/",
            "<b>code&\"x\"",
            "12.34<b>",
        ):
            self.assertNotIn(raw, body)

        # Escaped versions are present
        self.assertIn("&lt;b&gt;code&amp;&quot;x&quot;", body)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)
        self.assertIn("&lt;script&gt;t&lt;/script&gt;", body)
        self.assertIn("&lt;img src=x onerror=&quot;alert(2)&quot;&gt;", body)
        self.assertIn("&lt;svg/onload=alert(3)&gt;", body)
        self.assertIn("O&#x27;Brien &amp; &lt;Sons&gt;", body)
        self.assertIn("Chrome&quot; /&gt;&lt;script&gt;alert(4)&lt;/script&gt;", body)
        self.assertIn("&lt;script&gt;isp()&lt;/script&gt;", body)
        self.assertIn("12.34&lt;b&gt;, 56.78&lt;/b&gt;", body)


if __name__ == "__main__":
    unittest.main()

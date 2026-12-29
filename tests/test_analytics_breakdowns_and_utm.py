"""Tests for #140: referrer, browser, and OS analytics breakdowns, CSV export, and UTM builder."""

import csv
import io
import json
import os
import re
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import admin_panel
import app as app_module
import database


class AnalyticsBreakdownsAndUtmTests(unittest.TestCase):
    def setUp(self):
        self.db_fd, self.db_path = tempfile.mkstemp(suffix=".db")
        self.addCleanup(self._cleanup_db)

        self.db_patch = patch.object(database, "DATABASE", self.db_path)
        self.db_patch.start()
        self.addCleanup(self.db_patch.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.flask_app.config["WTF_CSRF_ENABLED"] = False

        with self.flask_app.app_context():
            database.ensure_db()
            admin_panel.ensure_admin_tables()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (id, username, email, password_hash) "
            "VALUES (1, 'owner', 'owner@example.com', 'hash')"
        )
        conn.execute(
            "INSERT INTO user_preferences (user_id, analytics_retention) VALUES (1, 0)"
        )
        conn.execute(
            "INSERT INTO links (id, user_id, code, primary_url, returning_url, behavior_rule, created_at) "
            "VALUES (1, 1, 'utm140', 'https://example.com', '', 'standard', '2026-12-29T00:00:00')"
        )
        conn.execute(
            "INSERT INTO links (id, user_id, code, primary_url, returning_url, behavior_rule, created_at) "
            "VALUES (2, 1, 'empty140', 'https://example.com/empty', '', 'standard', '2026-12-29T00:00:00')"
        )
        visits = [
            (1, "2026-12-29T10:00:00", "s1", "Curious", 0, "India", "Desktop", "Chrome", "Windows", "https://github.com", "h1"),
            (1, "2026-12-29T10:05:00", "s2", "Curious", 0, "India", "Mobile", "Safari", "iOS", "no referrer", "h2"),
            (1, "2026-12-29T10:10:00", "s3", "Curious", 0, "India", "Desktop", "Chrome", "Windows", "", "h3"),
            (1, "2026-12-29T10:15:00", "s4", "Curious", 0, "India", "Desktop", "=cmd|'/C calc'!A0", "Linux", "=HYPERLINK(\"http://evil\")", "h4"),
        ]
        conn.executemany(
            "INSERT INTO visits (link_id, ts, session_id, behavior, is_suspicious, country, device, browser, os, referrer, ip_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            visits,
        )
        conn.commit()
        conn.close()

        self.client = self.flask_app.test_client()
        with self.client.session_transaction() as sess:
            sess["uid"] = 1
            sess["username"] = "owner"

    def _cleanup_db(self):
        os.close(self.db_fd)
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_analytics_payload_and_canvases_include_referrer_browser_os(self):
        resp = self.client.get("/links/utm140")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        self.assertIn('id="referrerChart"', html)
        self.assertIn('id="browserChart"', html)
        self.assertIn('id="osChart"', html)
        self.assertIn('id="referrerTableBody"', html)
        self.assertIn('id="browserTableBody"', html)
        self.assertIn('id="osTableBody"', html)

        match = re.search(r"window\.analyticsData\s*=\s*(\{.*?\});", html, re.DOTALL)
        self.assertIsNotNone(match)
        payload = json.loads(match.group(1))

        ref_map = {r["label"]: r["count"] for r in payload["referrer"]}
        self.assertEqual(ref_map["Direct / No Referrer"], 2)
        self.assertEqual(ref_map["https://github.com"], 1)

        browser_map = {b["label"]: b["count"] for b in payload["browser"]}
        self.assertEqual(browser_map["Chrome"], 2)
        self.assertEqual(browser_map["Safari"], 1)

        os_map = {o["label"]: o["count"] for o in payload["os"]}
        self.assertEqual(os_map["Windows"], 2)
        self.assertEqual(os_map["iOS"], 1)
        self.assertEqual(os_map["Linux"], 1)

    def test_empty_visits_analytics_and_csv_export(self):
        resp = self.client.get("/links/empty140")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        match = re.search(r"window\.analyticsData\s*=\s*(\{.*?\});", html, re.DOTALL)
        self.assertIsNotNone(match)
        payload = json.loads(match.group(1))
        self.assertEqual(payload["referrer"], [])
        self.assertEqual(payload["browser"], [])
        self.assertEqual(payload["os"], [])

        csv_resp = self.client.get("/links/empty140/csv")
        self.assertEqual(csv_resp.status_code, 200)

    def test_csv_export_includes_sanitized_referrer_browser_os_rows(self):
        resp = self.client.get("/links/utm140/csv")
        self.assertEqual(resp.status_code, 200)
        rows = list(csv.reader(io.StringIO(resp.get_data(as_text=True))))

        referrers = {r[1]: int(r[2]) for r in rows if len(r) >= 3 and r[0] == "Referrer"}
        browsers = {r[1]: int(r[2]) for r in rows if len(r) >= 3 and r[0] == "Browser"}
        oses = {r[1]: int(r[2]) for r in rows if len(r) >= 3 and r[0] == "OS"}

        self.assertEqual(referrers["Direct / No Referrer"], 2)
        self.assertEqual(referrers["https://github.com"], 1)
        self.assertTrue(any(k.startswith("'=") for k in referrers))
        self.assertEqual(browsers["Chrome"], 2)
        self.assertTrue(any(k.startswith("'=") for k in browsers))
        self.assertEqual(oses["Windows"], 2)

    def test_dashboard_renders_optional_utm_builder(self):
        resp = self.client.get("/dashboard")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn('id="utmBuilderCollapse"', html)
        self.assertIn('id="utmSource"', html)
        self.assertIn('id="utmMedium"', html)
        self.assertIn('id="utmCampaign"', html)
        self.assertIn("searchParams", html)
        self.assertIn("applyUtmParameters", html)


if __name__ == "__main__":
    unittest.main()

"""Regression tests for hourly timezone alignment between analytics() and export_csv()."""

import csv
import io
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from datetime import datetime
from unittest.mock import Mock, patch

from flask import Flask, g

import database
from routes import links

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class CsvHourlyTimezoneTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db_path = temp.name + "/csv_tz.db"
        with patch.object(database, "DATABASE", db_path):
            database.ensure_db()
        self.db = sqlite3.connect(db_path)
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            INSERT INTO users (id, username, password_hash)
                VALUES (1, 'owner', 'test');
            INSERT INTO links (id, user_id, code, primary_url, created_at)
                VALUES (1, 1, 'demo', 'https://example.org', '2026-01-01');
            INSERT INTO user_preferences (user_id, analytics_retention)
                VALUES (1, 0);
        """)
        self.app = Flask(__name__)

    def add_visit(self, sid, ts_utc, tz_name):
        self.db.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, ts, timezone, "
            "is_suspicious, country, device) VALUES (?, ?, ?, ?, ?, 0, 'India', 'Desktop')",
            (1, sid, sid, ts_utc, tz_name),
        )

    def _call_analytics(self):
        with self.app.test_request_context("/links/demo"), patch.dict(
            "sys.modules", {"admin_panel": Mock()}
        ), patch.object(
            links, "render_template", lambda name, **data: data
        ), patch.object(links, "utcnow", return_value=datetime(2026, 2, 1)):
            g.user = {"id": 1}
            g.db = self.db
            return links.analytics("demo")

    def _call_export_csv(self, query_string=""):
        path = f"/links/demo/csv{query_string}"
        with self.app.test_request_context(path), patch.dict(
            "sys.modules", {"admin_panel": Mock()}
        ):
            g.user = {"id": 1}
            g.db = self.db
            resp = links.export_csv("demo")
        rows = list(csv.reader(io.StringIO(resp.get_data(as_text=True))))
        return resp, rows

    def test_default_export_csv_matches_analytics_utc_hourly_counts(self):
        # 18:00 UTC -> 23:30 Asia/Kolkata; 03:00 UTC -> 22:00 prev day America/New_York
        self.add_visit("v1", "2026-01-10T18:00:00", "Asia/Kolkata")
        self.add_visit("v2", "2026-01-10T18:15:00", "America/New_York")
        self.add_visit("v3", "2026-01-10T03:30:00", "America/New_York")

        page = self._call_analytics()
        analytics_hours = {
            f"{item['hour']}:00": item["count"]
            for item in page["hourly_data"]
            if item["count"] > 0
        }

        resp, rows = self._call_export_csv()
        self.assertEqual(resp.status_code, 200)
        csv_hours = {
            key: int(val)
            for category, key, val in rows[1:]
            if category == "Hourly (UTC)"
        }

        self.assertEqual(csv_hours, {"3:00": 1, "18:00": 2})
        self.assertEqual(csv_hours, analytics_hours)

    def test_export_csv_parses_trailing_z_utc_timestamps(self):
        self.add_visit("v1", "2026-01-10T18:00:00Z", "Asia/Kolkata")

        resp, rows = self._call_export_csv()
        self.assertEqual(resp.status_code, 200)
        csv_hours = {
            key: int(val)
            for category, key, val in rows[1:]
            if category == "Hourly (UTC)"
        }
        self.assertEqual(csv_hours, {"18:00": 1})

    def test_visitor_tz_mode_buckets_in_visitor_local_time(self):
        self.add_visit("v1", "2026-01-10T18:00:00", "Asia/Kolkata")
        self.add_visit("v2", "2026-01-10T03:30:00", "America/New_York")

        resp, rows = self._call_export_csv("?tz=visitor")
        self.assertEqual(resp.status_code, 200)
        csv_hours = {
            key: int(val)
            for category, key, val in rows[1:]
            if category == "Hourly (Visitor Local Time)"
        }

        # 18:00 UTC -> 23:30 IST (hour 23); 03:30 UTC -> 22:30 EST (hour 22)
        self.assertEqual(csv_hours, {"22:00": 1, "23:00": 1})

    def test_iana_tz_and_invalid_tz_fallback(self):
        self.add_visit("v1", "2026-01-10T18:00:00", "UTC")

        _, valid_rows = self._call_export_csv("?tz=Asia/Kolkata")
        valid_hours = {
            key: int(val)
            for category, key, val in valid_rows[1:]
            if category == "Hourly (Asia/Kolkata)"
        }
        self.assertEqual(valid_hours, {"23:00": 1})

        _, invalid_rows = self._call_export_csv("?tz==cmd")
        categories = [row[0] for row in invalid_rows[1:]]
        self.assertIn("Hourly (UTC)", categories)
        self.assertNotIn("Hourly (=cmd)", categories)

    def test_client_csv_export_js_suite_if_node_available(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js not available")
        test_path = os.path.join(REPO_ROOT, "tests", "test_csv_export_client.mjs")
        result = subprocess.run(
            [node, "--test", test_path],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + "\n" + result.stderr)


if __name__ == "__main__":
    unittest.main()

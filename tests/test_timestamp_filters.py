import os
import re
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import admin_panel
import database
import routes.links as links
from flask import Flask, g

FIXED_NOW = datetime(2026, 11, 28, 12, 0, 0)


class FixedDateTime(datetime):
    @classmethod
    def utcnow(cls):
        return cls(2026, 11, 26, 12, 0, 0)


class TimestampFilterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "test.db")
        with mock.patch.object(database, "DATABASE", self.db_path):
            database.ensure_db()
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("ALTER TABLE links ADD COLUMN security_profile_id INTEGER")
        self.conn.execute("""
            CREATE TABLE security_profiles (
                id INTEGER PRIMARY KEY, user_id INTEGER, is_default INTEGER DEFAULT 0
            )
        """)
        self.conn.execute("""
            CREATE TABLE ad_impressions (
                id INTEGER PRIMARY KEY,
                user_id INTEGER,
                ad_id INTEGER,
                ad_type TEXT,
                revenue REAL,
                timestamp TEXT DEFAULT (datetime('now'))
            )
        """)
        self.conn.commit()
        self.conn.create_function("datetime", -1, self.sqlite_datetime)

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def sqlite_datetime(self, *args):
        if args and args[0] == "now":
            value = FIXED_NOW
            if len(args) > 1:
                match = re.fullmatch(r"-(\d+) hours", args[1])
                if match:
                    value -= timedelta(hours=int(match.group(1)))
            return value.strftime("%Y-%m-%d %H:%M:%S")
        return args[0] if args else None

    def query_db(self, query, args=None, one=False):
        cursor = self.conn.execute(query, args or [])
        rows = cursor.fetchall()
        cursor.close()
        if one:
            return rows[0] if rows else None
        return rows

    def test_visitor_window_compares_iso_timestamps_with_iso_cutoff(self):
        self.conn.execute(
            "INSERT INTO users (id, username, password_hash, created_at) VALUES (1, 'u', 'x', ?)",
            ["2026-11-01 00:00:00"],
        )
        self.conn.execute("""
            INSERT INTO links
                (id, code, primary_url, created_at, user_id, behavior_rule_id, security_profile_id)
            VALUES (1, 'test', 'https://example.com', '2026-11-01T00:00:00', 1, NULL, NULL)
        """)
        for ts in ("2026-11-26T00:00:00.000000", "2026-11-26T01:00:00.000000"):
            self.conn.execute("""
                INSERT INTO visits (link_id, session_id, ip_hash, ts)
                VALUES (1, 'session', 'hash', ?)
            """, [ts])
        self.conn.commit()

        app = Flask(__name__)
        captured = {}

        def capture_template(template, **context):
            captured.update(context)
            return "rendered"

        with app.test_request_context("/links/test"):
            g.user = None
            with mock.patch.object(links, "query_db", side_effect=self.query_db), \
                    mock.patch.object(links, "utcnow", return_value=FIXED_NOW), \
                    mock.patch.object(links, "trust_score", return_value=0), \
                    mock.patch.object(links, "attention_decay", return_value={}), \
                    mock.patch.object(links, "render_template", side_effect=capture_template):
                result = links.analytics.__wrapped__("test")

        self.assertEqual(result, "rendered")
        self.assertEqual(captured["totals"]["interested"], 0)
        self.assertEqual(captured["totals"]["curious"], 1)

    def test_admin_analytics_uses_space_format_for_user_and_ad_timestamps(self):
        cutoff = "2026-11-19 12:00:00"
        before = "2026-11-19 11:59:59"
        self.conn.executemany("""
            INSERT INTO users (id, username, email, password_hash, created_at)
            VALUES (?, ?, ?, 'x', ?)
        """, [(1, "included", "a@example.com", cutoff), (2, "excluded", "b@example.com", before)])
        for user_id, ts in ((1, cutoff), (2, before)):
            self.conn.execute("""
                INSERT INTO ad_impressions (user_id, ad_type, revenue, timestamp)
                VALUES (?, 'large', 1.0, ?)
            """, [user_id, ts])
        self.conn.execute("""
            INSERT INTO links (code, primary_url, created_at, user_id)
            VALUES ('included', 'https://example.com', '2026-11-19T12:00:00', 1)
        """)
        self.conn.execute("""
            INSERT INTO links (code, primary_url, created_at, user_id)
            VALUES ('excluded', 'https://example.org', '2026-11-19T11:59:59', 1)
        """)
        self.conn.commit()

        app = Flask(__name__)
        captured = {}

        def capture_template(template, **context):
            captured.update(context)
            return "rendered"

        with app.test_request_context("/admin/analytics?days=7"):
            with mock.patch.object(admin_panel, "query_db", side_effect=self.query_db), \
                    mock.patch.object(admin_panel, "datetime", FixedDateTime), \
                    mock.patch.object(admin_panel, "render_template", side_effect=capture_template):
                result = admin_panel.analytics.__wrapped__()

        self.assertEqual(result, "rendered")
        self.assertEqual(captured["total_impressions"], 1)
        self.assertEqual(captured["total_revenue"], 1.0)
        self.assertEqual(sum(row["new_users"] for row in captured["user_growth"]), 1)
        self.assertEqual(sum(row["new_links"] for row in captured["link_trends"]), 1)


if __name__ == "__main__":
    unittest.main()

"""Regression checks for analytics template data and SQL statement counts."""

import sqlite3
import tempfile
import unittest
from datetime import datetime
from unittest.mock import Mock, patch

from flask import Flask, g

import database
from routes import links


class AnalyticsQueries(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = temp.name + "/analytics.db"
        with patch.object(database, "DATABASE", path):
            database.ensure_db()
            database.ensure_db()
        self.db = sqlite3.connect(path)
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            ALTER TABLE links ADD COLUMN security_profile_id INTEGER;
            CREATE TABLE security_profiles (user_id INTEGER, is_default INT);
            INSERT INTO behavior_rules
                (user_id, rule_name, is_default, engaged_threshold)
                VALUES (1, 'custom', 1, 4);
            INSERT INTO user_preferences (user_id, analytics_retention)
                VALUES (1, 0);
        """)
        self.add_link(1)
        self.app = Flask(__name__)

    def add_link(self, key, owner=1):
        self.db.execute(
            "INSERT INTO links(id, code, primary_url, created_at, user_id) "
            "VALUES (?, ?, 'https://example.org', '2025-01-01', ?)",
            (key, f"code{key}", owner),
        )

    def visit(self, sid, ts, link=1, flag=0):
        self.db.execute(
            "INSERT INTO visits(link_id, session_id, ip_hash, ts, "
            "is_suspicious, country, device) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (link, sid, sid, ts, flag, "India", "Mobile"),
        )

    def render(self, path="/links/code1"):
        statements = []
        with self.app.test_request_context(path), patch.dict(
            "sys.modules", {"admin_panel": Mock()}
        ), patch.object(
            links, "render_template", lambda name, **data: data
        ), patch.object(links, "utcnow", return_value=datetime(2025, 1, 5)):
            g.user = {"id": 1}
            g.db = self.db
            self.db.set_trace_callback(statements.append)
            try:
                if path.startswith("/links/"):
                    result = links.analytics("code1")
                else:
                    result = links.analytics_overview()
            finally:
                self.db.set_trace_callback(None)
        return result, len(statements)

    def test_full_history_and_tied_timestamps(self):
        empty, baseline = self.render()
        self.assertEqual(empty["totals"]["total"], 0)
        for _ in range(3):
            self.visit("repeat", "2024-01-01")
        for i in range(200):
            self.visit(str(i), "2025-01-02")
        self.visit("repeat", "2025-01-04", flag=1)
        self.visit("single", "2025-01-04")
        self.visit("pair", "2025-01-04T01:00")
        self.visit("pair", "2025-01-04T02:00")
        data, count = self.render()
        self.assertEqual(count, baseline)
        self.assertEqual(len(data["visits"]), 200)
        labels = {v["ip_hash"]: v["behavior"] for v in data["visits"]}
        self.assertEqual(labels["repeat"], "Highly engaged")
        self.assertEqual(labels["single"], "Curious")
        self.assertEqual(labels["pair"], "Interested")
        self.assertNotIn("session_id", data["visits"][0])
        self.assertEqual(data["totals"]["total"], 207)
        self.assertEqual(data["totals"]["unique_visitors"], 203)
        self.assertEqual(data["totals"]["suspicious"], 1)
        self.assertEqual(data["hourly_data"][0]["count"], 205)
        self.assertEqual(data["daily_data"][6]["count"], 4)
        self.assertEqual([r["count"] for r in data["attention"]], [3, 200, 4])

    def test_overview_counts_and_scope(self):
        path = "/analytics-overview"
        small, baseline = self.render(path)
        self.assertEqual(small["link_stats"], {1: {"clicks": 0}})
        for i in range(2, 31):
            self.add_link(i)
        self.add_link(31, owner=2)
        for key in (1, 30, 30, 31):
            self.visit("shared", "2025-01-01", key)
        self.visit("private", "2025-01-01", 31)
        page, count = self.render(path)
        self.assertEqual(count, baseline)
        self.assertEqual(len(page["link_stats"]), 25)
        self.assertEqual(page["link_stats"][30]["clicks"], 2)
        self.assertEqual(page["link_stats"][29]["clicks"], 0)
        self.assertNotIn(1, page["link_stats"])
        self.assertEqual(page["total_clicks"], 3)
        self.assertEqual(page["unique_visitors"], 1)
        filtered, _ = self.render(path + "?q=code30")
        self.assertEqual(filtered["link_stats"], {30: {"clicks": 2}})
        self.assertEqual(filtered["total_clicks"], 3)

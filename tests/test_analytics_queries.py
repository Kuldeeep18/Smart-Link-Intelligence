"""Regression checks for analytics template data and SQL statement counts."""

import re
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

from flask import Flask, g

import database
from config import USER_SESSION_KEY
from routes import links


def test_engagement_date_badge(client):
    with client.application.app_context():
        db = database.get_db()
        user_id = db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("badgeuser", "badge@example.com", "test-hash"),
        ).lastrowid
        db.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at) "
            "VALUES (?, ?, ?, datetime('now'))",
            (user_id, "badge1", "https://example.com"),
        )
        db.commit()

    with client.session_transaction() as session:
        session[USER_SESSION_KEY] = user_id
        session["username"] = "badgeuser"

    cases = [
        ("", "All Retained Dates"),
        ("?days=7", "Last 7 Days"),
        ("?days=30", "Last 30 Days"),
        ("?days=90", "Last 90 Days"),
        ("?start=2025-01-02&end=2025-01-03", "2025-01-02 to 2025-01-03"),
    ]
    for query, expected in cases:
        response = client.get("/links/badge1" + query)
        assert response.status_code == 200
        # The date filter buttons elsewhere on the page can contain the same text.
        badge = re.search(
            r"Engagement Trends \(Daily\)</h4>\s*<span\b[^>]*>([^<]+)</span>",
            response.get_data(as_text=True),
        )
        assert badge is not None, query
        assert badge.group(1).strip() == expected, query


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

    def test_custom_date_range_includes_the_entire_end_date(self):
        self.visit("before", "2025-01-01T12:00:00", flag=1)
        self.visit("inside", "2025-01-02T09:00:00")
        self.visit("inside", "2025-01-03T23:59:59")
        self.visit("after", "2025-01-04T00:00:00", flag=1)

        data, _ = self.render("/links/code1?start=2025-01-02&end=2025-01-03")

        self.assertEqual(data["totals"]["total"], 2)
        self.assertEqual(data["totals"]["unique_visitors"], 1)
        self.assertEqual([v["ip_hash"] for v in data["visits"]], ["inside", "inside"])
        self.assertEqual(data["hourly_data"][23]["count"], 1)
        self.assertEqual(sum(day["count"] for day in data["daily_data"]), 2)
        self.assertEqual(data["device_data"][0]["count"], 2)
        self.assertEqual(data["trust"], 70)
        self.assertEqual(data["analytics_payload"]["country"], [{"country": "India", "count": 1}])

    def test_custom_range_applies_before_display_limit(self):
        self.visit("at-start", "2025-01-02 00:00:00")
        self.visit("at-end", "2025-01-02T23:59:59.999999")
        for _ in range(200):
            self.visit("newer", "2025-01-03")
        data, _ = self.render("/links/code1?start=2025-01-02&end=2025-01-02")
        self.assertEqual([v["ip_hash"] for v in data["visits"]], ["at-end", "at-start"])
        self.assertEqual(data["totals"]["total"], 2)

    def test_day_presets(self):
        now = datetime(2025, 1, 5)
        for age in (2, 20, 80, 100):
            self.visit(str(age), (now - timedelta(days=age)).isoformat())
        for days, ages in ((7, ["2"]), (30, ["2", "20"]), (90, ["2", "20", "80"])):
            with self.subTest(days=days):
                data, _ = self.render(f"/links/code1?days={days}")
                self.assertEqual([v["ip_hash"] for v in data["visits"]], ages)
                self.assertEqual(data["totals"]["total"], len(ages))
                self.assertEqual(data["totals"]["unique_visitors"], len(ages))

    def test_retention_with_custom_range_and_with_no_parameters(self):
        self.db.execute("UPDATE user_preferences SET analytics_retention = 2 WHERE user_id = 1")
        self.visit("expired", "2025-01-03T11:59:59")
        self.visit("cutoff", "2025-01-03 12:00:00")
        self.visit("later", "2025-01-04T00:00:00")
        with patch.object(database, "datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime(2025, 1, 5, 12, tzinfo=timezone.utc)
            for query, expected in (("", ["later", "cutoff"]),
                                    ("?start=2024-12-01&end=2025-01-03", ["cutoff"])):
                with self.subTest(query=query):
                    data, _ = self.render("/links/code1" + query)
                    self.assertEqual([v["ip_hash"] for v in data["visits"]], expected)
                    self.assertEqual(data["totals"]["total"], len(expected))

    def test_seven_day_preset_includes_today_and_the_previous_six_utc_dates(self):
        self.visit("before", "2024-12-29T23:59:59.999999Z")
        self.visit("first", "2024-12-30 00:00:00")
        self.visit("last", "2025-01-05T23:59:59.999999Z")
        self.visit("after", "2025-01-06T00:00:00")
        data, _ = self.render("/links/code1?days=7")
        self.assertEqual([v["ip_hash"] for v in data["visits"]], ["last", "first"])
        self.assertEqual(data["hourly_data"][23]["count"], 1)

    def test_country_payload_counts_visitors_with_repeat_clicks(self):
        self.visit("repeat", "2025-01-02")
        self.visit("repeat", "2025-01-03")
        self.visit("other", "2025-01-03")
        self.db.execute("UPDATE visits SET country = 'Canada' WHERE ip_hash = 'other'")
        data, _ = self.render()
        payload = data["analytics_payload"]
        self.assertEqual({r["country"]: r["count"] for r in payload["country"]},
                         {"India": 1, "Canada": 1})
        self.assertEqual(payload["totals"]["total"], 3)
        self.assertEqual(payload["totals"]["unique_visitors"], 2)
        self.assertNotIn("debug_version", payload)

    def test_empty_country_payload(self):
        data, _ = self.render()
        payload = data["analytics_payload"]
        self.assertEqual(payload["country"], [])
        self.assertEqual(payload["totals"]["total"], 0)
        self.assertEqual(payload["totals"]["unique_visitors"], 0)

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

    def test_overview_sorts_all_matching_links_before_pagination(self):
        for key in range(2, 14):
            self.add_link(key)
        self.add_link(14, owner=2)
        for key in (1, 1, 1, 2, 2, 14, 14, 14, 14):
            self.visit(str(key), "2025-01-02", link=key)
        path = "/analytics-overview?q=code&per_page=10"
        newest, _ = self.render(path + "&sort=newest")
        self.assertEqual(newest["links"][0]["id"], 13)
        first, _ = self.render(path + "&sort=clicks")
        second, _ = self.render(path + "&sort=clicks&page=2")
        ids = [row["id"] for page in (first, second) for row in page["links"]]
        self.assertEqual(ids[:2], [1, 2])
        self.assertCountEqual(ids, range(1, 14))
        repeat, _ = self.render(path + "&sort=clicks&page=2")
        self.assertEqual([row["id"] for row in repeat["links"]], ids[10:])

    def test_overview_daily_trend_uses_retained_account_visits(self):
        self.add_link(2)
        self.add_link(3, owner=2)
        self.visit("expired", "2024-12-31", link=1)
        self.visit("visitor", "2025-01-03", link=1)
        self.visit("visitor", "2025-01-03T12:00:00", link=2)
        self.visit("visitor", "2025-01-04", link=2)
        self.visit("foreign", "2025-01-03", link=3)
        with patch.object(database, "retention_cutoff", return_value="2025-01-01 00:00:00"):
            page, _ = self.render("/analytics-overview?q=code1")
        self.assertEqual(page["total_clicks"], 3)
        self.assertEqual(page["unique_visitors"], 1)
        days = page["chart_data"]["dailyClicks"]
        self.assertEqual({d["date"]: d["count"] for d in days if d["count"]},
                         {"2025-01-03": 2, "2025-01-04": 1})

    def test_weekend_insight_uniform_traffic(self):
        for day in range(7):
            ts = datetime(2024, 12, 30, 12) + timedelta(days=day)
            self.visit(f"visitor-{day}", ts.isoformat())
        data, _ = self.render()
        self.assertEqual(data["weekend_insight"],
                         "Traffic is fairly consistent between weekdays and weekends.")

    def test_weekend_insight_higher_weekend_average(self):
        for day in range(7):
            ts = datetime(2024, 12, 30, 12) + timedelta(days=day)
            for index in range(1 if day < 5 else 2):
                self.visit(f"visitor-{day}-{index}", ts.isoformat())
        data, _ = self.render()
        self.assertIn("Weekend traffic shows 100% increase", data["weekend_insight"])

    def test_weekend_insight_missing_weekend_data(self):
        self.visit("weekday", "2024-12-30T12:00:00")
        data, _ = self.render()
        self.assertEqual(data["weekend_insight"],
                         "Gathering engagement pattern data...")

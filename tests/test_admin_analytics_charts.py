"""Regression tests for admin revenue analytics chart payloads (issue #131).

These tests exercise the /admin/analytics route through Flask's test client
using an isolated SQLite database. They inspect the chart payloads embedded
in the rendered page so they verify what the browser chart code receives.
"""

import json
import os
import re
import sqlite3
import tempfile
import unittest
from datetime import datetime
from unittest.mock import patch

import config
import database


FIXED_NOW = datetime(2026, 1, 15, 12, 0, 0)


class _FixedDateTime(datetime):
    """Keep analytics date windows deterministic across test runs."""

    @classmethod
    def utcnow(cls):
        return FIXED_NOW


def _extract_js_arrays(html):
    """Return top-level JavaScript array literals assigned to variables."""
    arrays = {}
    declaration = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*")
    decoder = json.JSONDecoder()
    for match in declaration.finditer(html):
        start = match.end()
        if start >= len(html) or html[start] != "[":
            continue
        try:
            value, _ = decoder.raw_decode(html, start)
        except json.JSONDecodeError:
            continue
        arrays[match.group(1)] = value
    return arrays


def _revenue_chart_rows(html):
    """Find the revenue series rendered for the revenueChart widget."""
    arrays = _extract_js_arrays(html)
    for name, rows in arrays.items():
        if not isinstance(rows, list):
            continue
        if rows and all(
            isinstance(row, dict)
            and "date" in row
            and any(key in row for key in ("daily_revenue", "revenue", "amount"))
            for row in rows
        ):
            return rows
        if not rows and "revenue" in name.lower():
            return rows
    raise AssertionError("Revenue chart payload was not found in rendered HTML")


def _growth_chart_series(html):
    """Return (dates, new_users, new_links) as rendered for growthChart.

    Supports either a single combined series carrying both values per date or
    two separate series that must already share the same ordered date axis.
    """
    arrays = _extract_js_arrays(html)
    combined = []
    user_rows = []
    link_rows = []
    empty_growth_arrays = []

    for name, rows in arrays.items():
        if not isinstance(rows, list):
            continue
        if not rows:
            if any(token in name.lower() for token in ("growth", "user", "link")):
                empty_growth_arrays.append(rows)
            continue
        if not all(isinstance(row, dict) for row in rows):
            continue
        has_users = any("new_users" in row for row in rows)
        has_links = any("new_links" in row for row in rows)
        if has_users and has_links:
            combined.append(rows)
        elif has_users:
            user_rows.append(rows)
        elif has_links:
            link_rows.append(rows)

    if combined:
        rows = combined[0]
        return (
            [row.get("date") for row in rows],
            [row.get("new_users") or 0 for row in rows],
            [row.get("new_links") or 0 for row in rows],
        )

    if user_rows or link_rows:
        if not (user_rows and link_rows):
            raise AssertionError(
                "Growth chart must expose both user and link series on a shared date axis"
            )
        user_data = user_rows[0]
        link_data = link_rows[0]
        user_dates = [row.get("date") for row in user_data]
        link_dates = [row.get("date") for row in link_data]
        if user_dates != link_dates:
            raise AssertionError(
                "Growth chart date axes are not aligned: "
                f"users={user_dates}, links={link_dates}"
            )
        return (
            user_dates,
            [row.get("new_users") or 0 for row in user_data],
            [row.get("new_links") or 0 for row in link_data],
        )

    if empty_growth_arrays:
        return [], [], []

    raise AssertionError("Growth chart payload was not found in rendered HTML")


class AdminAnalyticsChartTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.db_path = os.path.join(self.tmpdir.name, "analytics_charts.db")

        for module in (config, database):
            patcher = patch.object(module, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        # Import after the temp DATABASE patch so module-level table creation
        # in admin_panel.py and app.py cannot touch the real database.
        global admin_panel
        import admin_panel
        import app as app_module

        for module in (admin_panel, app_module):
            patcher = patch.object(module, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()
        with self.client.session_transaction() as sess:
            sess[admin_panel.ADMIN_SESSION_KEY] = True

        self._link_seq = 0
        # Fixture rows outside every requested date window keep link/impression
        # ownership valid without polluting growth counts.
        self.owner_id = self._insert_user("fixture_owner", "2025-01-01 00:00:00")
        self.anchor_link_id = self._insert_link(self.owner_id, "2025-01-01 00:00:00")

    def _execute(self, sql, params=()):
        conn = sqlite3.connect(self.db_path)
        try:
            cur = conn.execute(sql, params)
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    def _insert_user(self, username, created_at):
        return self._execute(
            "INSERT INTO users (username, email, password_hash, created_at) "
            "VALUES (?, ?, ?, ?)",
            (username, f"{username}@example.com", "hash", created_at),
        )

    def _insert_users(self, created_at, count):
        for index in range(count):
            self._insert_user(f"user_{created_at[:10]}_{index}", created_at)

    def _insert_link(self, user_id, created_at, code=None):
        if code is None:
            self._link_seq += 1
            code = f"chartcode{self._link_seq}"
        return self._execute(
            "INSERT INTO links (user_id, code, primary_url, created_at) "
            "VALUES (?, ?, ?, ?)",
            (user_id, code, "https://example.com", created_at),
        )

    def _insert_links(self, created_at, count):
        for _ in range(count):
            self._insert_link(self.owner_id, created_at)

    def _insert_impression(self, timestamp, revenue=1.0):
        self._execute(
            "INSERT INTO ad_impressions "
            "(link_id, user_id, ad_type, ad_position, revenue, timestamp) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (self.anchor_link_id, self.owner_id, "large", 1, revenue, timestamp),
        )

    def _analytics_response(self, query=""):
        with patch.object(admin_panel, "datetime", _FixedDateTime):
            return self.client.get(f"/admin/analytics{query}")

    def test_revenue_chart_payload_is_ordered_oldest_to_newest(self):
        self._insert_impression("2026-01-02 10:00:00", 10.0)
        self._insert_impression("2026-01-01 10:00:00", 5.0)
        self._insert_impression("2026-01-03 10:00:00", 2.0)

        response = self._analytics_response()
        self.assertEqual(response.status_code, 200)
        rows = _revenue_chart_rows(response.get_data(as_text=True))
        self.assertEqual(
            [row["date"] for row in rows],
            ["2026-01-01", "2026-01-02", "2026-01-03"],
        )
        self.assertEqual([row["daily_revenue"] for row in rows], [5.0, 10.0, 2.0])

    def test_growth_chart_aligns_disjoint_dates_with_zero_fill(self):
        self._insert_users("2026-01-01 09:00:00", 3)
        self._insert_users("2026-01-03 09:00:00", 5)
        self._insert_links("2026-01-02 09:00:00", 4)
        self._insert_links("2026-01-03 09:00:00", 7)

        response = self._analytics_response()
        self.assertEqual(response.status_code, 200)
        dates, users, links = _growth_chart_series(response.get_data(as_text=True))
        self.assertEqual(dates, ["2026-01-01", "2026-01-02", "2026-01-03"])
        self.assertEqual(users, [3, 0, 5])
        self.assertEqual(links, [0, 4, 7])

    def test_growth_chart_includes_registration_only_dates(self):
        self._insert_users("2026-01-01 09:00:00", 2)
        self._insert_users("2026-01-02 09:00:00", 1)

        response = self._analytics_response()
        self.assertEqual(response.status_code, 200)
        dates, users, links = _growth_chart_series(response.get_data(as_text=True))
        self.assertEqual(dates, ["2026-01-01", "2026-01-02"])
        self.assertEqual(users, [2, 1])
        self.assertEqual(links, [0, 0])

    def test_growth_chart_includes_link_only_dates(self):
        self._insert_links("2026-01-01 09:00:00", 3)
        self._insert_links("2026-01-03 09:00:00", 1)

        response = self._analytics_response()
        self.assertEqual(response.status_code, 200)
        dates, users, links = _growth_chart_series(response.get_data(as_text=True))
        self.assertEqual(dates, ["2026-01-01", "2026-01-03"])
        self.assertEqual(users, [0, 0])
        self.assertEqual(links, [3, 1])

    def test_growth_chart_handles_empty_datasets(self):
        response = self._analytics_response()
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertEqual(_revenue_chart_rows(html), [])
        self.assertEqual(_growth_chart_series(html), ([], [], []))

    def test_growth_chart_aligns_identical_dates(self):
        self._insert_users("2026-01-01 09:00:00", 1)
        self._insert_users("2026-01-02 09:00:00", 2)
        self._insert_links("2026-01-01 09:00:00", 4)
        self._insert_links("2026-01-02 09:00:00", 3)

        response = self._analytics_response()
        self.assertEqual(response.status_code, 200)
        dates, users, links = _growth_chart_series(response.get_data(as_text=True))
        self.assertEqual(dates, ["2026-01-01", "2026-01-02"])
        self.assertEqual(users, [1, 2])
        self.assertEqual(links, [4, 3])

    def test_null_revenue_aggregates_render_as_zero(self):
        # Simulate a legacy/nullable ad_impressions schema.
        conn = sqlite3.connect(self.db_path)
        try:
            conn.executescript(
                """
                DROP TABLE ad_impressions;
                CREATE TABLE ad_impressions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    link_id INTEGER NOT NULL,
                    user_id INTEGER NOT NULL,
                    ad_type TEXT NOT NULL,
                    ad_position INTEGER NOT NULL,
                    revenue REAL,
                    ip_address TEXT,
                    ad_id INTEGER,
                    timestamp TEXT DEFAULT (datetime('now'))
                );
                """
            )
            conn.commit()
        finally:
            conn.close()
        self._insert_impression("2026-01-10 10:00:00", revenue=None)

        response = self._analytics_response()
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        rows = _revenue_chart_rows(html)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["date"], "2026-01-10")
        self.assertEqual(rows[0]["daily_revenue"], 0)
        self.assertIn("$0.00", html)

    def test_null_impression_totals_are_handled_defensively(self):
        self._insert_impression("2026-01-10 10:00:00", revenue=5.0)
        real_query_db = admin_panel.query_db

        def query_with_null_impressions(query, args=None, one=False):
            rows = real_query_db(query, args, one)
            if not one and isinstance(rows, list) and rows:
                first = rows[0]
                keys = set(first.keys()) if hasattr(first, "keys") else set(first)
                if {"date", "daily_revenue", "impressions"} <= keys:
                    return [
                        {**dict(row), "impressions": None}
                        for row in rows
                    ]
            return rows

        with patch.object(
            admin_panel, "query_db", side_effect=query_with_null_impressions
        ):
            response = self._analytics_response()

        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        rows = _revenue_chart_rows(html)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].get("daily_revenue"), 5.0)
        self.assertEqual(rows[0].get("impressions") or 0, 0)
        self.assertIn('<h3 class="mb-0">0</h3>', html)

    def test_analytics_respects_date_range_filter(self):
        self._insert_user("user_in_range", "2026-01-10 09:00:00")
        self._insert_user("user_old", "2026-01-01 09:00:00")
        self._insert_link(self.owner_id, "2026-01-10 09:00:00")
        self._insert_link(self.owner_id, "2026-01-01 09:00:00")
        self._insert_impression("2026-01-10 10:00:00", revenue=5.0)
        self._insert_impression("2026-01-01 10:00:00", revenue=99.0)

        response_7 = self._analytics_response("?days=7")
        self.assertEqual(response_7.status_code, 200)
        html_7 = response_7.get_data(as_text=True)
        self.assertEqual(
            [row["date"] for row in _revenue_chart_rows(html_7)],
            ["2026-01-10"],
        )
        dates_7, users_7, links_7 = _growth_chart_series(html_7)
        self.assertEqual(dates_7, ["2026-01-10"])
        self.assertEqual(users_7, [1])
        self.assertEqual(links_7, [1])

        response_30 = self._analytics_response("?days=30")
        self.assertEqual(response_30.status_code, 200)
        html_30 = response_30.get_data(as_text=True)
        self.assertEqual(
            {row["date"] for row in _revenue_chart_rows(html_30)},
            {"2026-01-01", "2026-01-10"},
        )
        dates_30, users_30, links_30 = _growth_chart_series(html_30)
        self.assertEqual(set(dates_30), {"2026-01-01", "2026-01-10"})
        self.assertEqual(users_30, [1, 1])
        self.assertEqual(links_30, [1, 1])

    def test_analytics_page_renders_with_valid_payloads(self):
        self._insert_users("2026-01-01 09:00:00", 2)
        self._insert_links("2026-01-02 09:00:00", 1)
        self._insert_impression("2026-01-01 10:00:00", revenue=12.34)
        self._insert_impression("2026-01-02 10:00:00", revenue=0.66)

        response = self._analytics_response()
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("Revenue Analytics", html)
        self.assertIn('id="revenueChart"', html)
        self.assertIn('id="growthChart"', html)
        self.assertIn("$13.00", html)


if __name__ == "__main__":
    unittest.main()

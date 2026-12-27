"""Regression tests for link status UI across overview and admin views (#124)."""

import json
import os
import re
import sqlite3
import tempfile
import unittest

import admin_panel
import app as app_module
import config
import database

MODULES = (config, database, app_module, admin_panel)

ALL_STATES = ("Active", "High Interest", "Decaying", "Paused", "Inactive")

EXPECTED_ADMIN_BADGES = {
    "Active": "bg-success",
    "High Interest": "bg-primary",
    "Decaying": "bg-warning",
    "Paused": "bg-secondary",
    "Inactive": "bg-danger",
}


class LinkStatusUITests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.original_dbs = [module.DATABASE for module in MODULES]
        for module in MODULES:
            module.DATABASE = self.db_path

        self.app = app_module.create_app()
        self.app.config["TESTING"] = True
        self.app.config["UPLOAD_FOLDER"] = self.tmpdir.name
        self.client = self.app.test_client()

        self.user_id = self._insert(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            "alice", "alice@example.com", "hash",
        )

    def tearDown(self):
        for module, path in zip(MODULES, self.original_dbs):
            module.DATABASE = path
        self.tmpdir.cleanup()

    def _insert(self, query, *args):
        conn = sqlite3.connect(self.db_path)
        try:
            row_id = conn.execute(query, args).lastrowid
            conn.commit()
            return row_id
        finally:
            conn.close()

    def _add_link(self, code, state, manually_paused=0):
        return self._insert(
            """
            INSERT INTO links (user_id, code, primary_url, behavior_rule, state, manually_paused, created_at)
            VALUES (?, ?, ?, 'standard', ?, ?, '2026-01-15T12:00:00')
            """,
            self.user_id, code, f"https://example.com/{code}", state, manually_paused,
        )

    def _login_user(self):
        with self.client.session_transaction() as sess:
            sess[config.USER_SESSION_KEY] = self.user_id

    def _login_admin(self):
        with self.client.session_transaction() as sess:
            sess[config.ADMIN_SESSION_KEY] = True

    def test_analytics_overview_cards_and_chart_include_all_five_states(self):
        counts = {
            "Active": 1,
            "High Interest": 2,
            "Decaying": 1,
            "Inactive": 1,
            "Paused": 3,
        }
        idx = 0
        for state, count in counts.items():
            for _ in range(count):
                idx += 1
                self._add_link(
                    f"st{idx}",
                    state,
                    manually_paused=1 if state == "Paused" else 0,
                )

        self._login_user()
        resp = self.client.get("/analytics-overview")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        card_pattern = re.compile(
            r'<div class="h4 fw-bold text-[^"]+ mb-1">(\d+)</div>\s*'
            r'<div class="small text-[^"]+">([^<]+)</div>'
        )
        rendered_counts = {
            label.strip(): int(value) for value, label in card_pattern.findall(html)
        }
        self.assertEqual(rendered_counts, counts)

        chart_match = re.search(r"window\.dashboardData\s*=\s*(\{.*?\});", html, re.S)
        self.assertIsNotNone(chart_match)
        payload = json.loads(chart_match.group(1))
        chart_counts = {row["state"]: row["count"] for row in payload["linkStats"]}
        self.assertEqual(chart_counts, counts)

    def test_analytics_overview_renders_with_only_paused_link(self):
        self._add_link("onlypaused", "Paused", manually_paused=1)
        self._login_user()
        resp = self.client.get("/analytics-overview")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        card_pattern = re.compile(
            r'<div class="h4 fw-bold text-[^"]+ mb-1">(\d+)</div>\s*'
            r'<div class="small text-[^"]+">([^<]+)</div>'
        )
        rendered_counts = {
            label.strip(): int(value) for value, label in card_pattern.findall(html)
        }
        self.assertEqual(
            rendered_counts,
            {"Active": 0, "High Interest": 0, "Decaying": 0, "Inactive": 0, "Paused": 1},
        )

    def test_admin_user_detail_state_badges(self):
        cases = list(EXPECTED_ADMIN_BADGES.items()) + [("UnknownState", "bg-secondary")]
        for idx, (state, _) in enumerate(cases, start=1):
            self._add_link(
                f"adm{idx}",
                state,
                manually_paused=1 if state == "Paused" else 0,
            )

        self._login_admin()
        resp = self.client.get(f"/admin/users/{self.user_id}")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)

        for idx, (state, expected_class) in enumerate(cases, start=1):
            with self.subTest(state=state):
                row_match = re.search(
                    rf"<tr[^>]*>.*?<code[^>]*>adm{idx}</code>.*?</tr>",
                    html,
                    re.S,
                )
                self.assertIsNotNone(row_match, f"Row for adm{idx} ({state}) not found")
                badge_match = re.search(
                    rf'<span\s+class="badge\s+(bg-[a-z]+)"\s*>\s*{re.escape(state)}\s*</span>',
                    row_match.group(0),
                )
                self.assertIsNotNone(badge_match, f"Badge for {state} not found")
                self.assertEqual(badge_match.group(1), expected_class)

    def test_main_js_link_status_chart_has_distinct_colors_for_all_states(self):
        js_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "static", "js", "main.js",
        )
        with open(js_path, "r", encoding="utf-8") as fh:
            js_source = fh.read()

        block_match = re.search(r"const colors = \{(.*?)\};", js_source, re.S)
        self.assertIsNotNone(block_match)
        color_map = dict(re.findall(r"'([^']+)':\s*'([^']+)'", block_match.group(1)))

        for state in ALL_STATES:
            with self.subTest(state=state):
                self.assertIn(state, color_map)
        self.assertEqual(len(set(color_map[state] for state in ALL_STATES)), len(ALL_STATES))

        fallback_match = re.search(
            r"colors\[label\]\s*\|\|\s*'([^']+)'", js_source
        )
        self.assertIsNotNone(fallback_match)
        self.assertNotEqual(color_map["Paused"], fallback_match.group(1))


if __name__ == "__main__":
    unittest.main()

"""Regression tests for GET /analytics-overview/export-excel (#132)."""

import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from contextlib import closing

from flask import Flask, g, session

from flask import Flask, g, session

import admin_panel
import database
from routes import auth, links, main

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class AnalyticsOverviewExcelExportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db_path = os.path.join(temp.name, "overview_export.db")
        self.start_patch(patch.object(database, "DATABASE", db_path))
        database.ensure_db()

        with closing(sqlite3.connect(db_path)) as db:
            db.executescript("""
                # Keep the existing SQL statements here unchanged.
            """)
            db.commit()
            db.executescript("""
                INSERT INTO users (id, username, password_hash)
                    VALUES (1, 'owner', 'hash'), (2, 'other', 'hash');
                INSERT INTO user_preferences (user_id, analytics_retention)
                    VALUES (1, 0), (2, 0);
                INSERT INTO links (
                    id, user_id, code, primary_url, returning_url, cta_url,
                    behavior_rule, state, manually_paused, created_at
                ) VALUES
                    (1, 1, 'alpha', 'https://alpha.example', 'https://ret.example',
                     'https://cta.example', 'standard', 'Active', 0, '2026-01-01'),
                    (2, 1, 'beta-paused', 'https://beta.example', NULL, NULL,
                     'progression', 'Active', 1, '2026-01-02'),
                    (3, 1, '=HYPERLINK("https://evil.example")',
                     'https://evil.example/?x=<script>alert(1)</script>',
                     '+SUM(1,2)', '@cmd|calc',
                     'password_protected', 'Inactive', 0, '2026-01-03'),
                    (4, 2, 'secret-other-user', 'https://other.example', NULL, NULL,
                     'standard', 'Active', 0, '2026-01-04');
                INSERT INTO visits (link_id, session_id, ip_hash, ts, ip_address)
                    VALUES
                        (1, 's1', 'h1', '2026-01-05', '192.0.2.1'),
                        (1, 's2', 'h2', '2026-01-06', '192.0.2.2'),
                        (4, 's3', 'h3', '2026-01-07', '192.0.2.3');
            """)
            db.commit()

        self.db_path = db_path
        app = Flask(
            __name__,
            template_folder=os.path.join(REPO_ROOT, "templates"),
            static_folder=os.path.join(REPO_ROOT, "static"),
        )
        app.config.update(TESTING=True, SECRET_KEY="test-secret-132")
        app.register_blueprint(links.links_bp)
        app.register_blueprint(auth.auth_bp)
        app.register_blueprint(main.main_bp)
        app.teardown_appcontext(database.close_db)

        @app.before_request
        def load_user():
            uid = session.get("uid")
            g.user = (
                database.query_db("SELECT * FROM users WHERE id = ?", [uid], one=True)
                if uid
                else None
            )

        self.track_mock = self.start_patch(
            patch.object(admin_panel, "track_user_activity")
        )
        self.client = app.test_client()

    def start_patch(self, patcher):
        mock = patcher.start()
        self.addCleanup(patcher.stop)
        return mock

    def authenticate(self, uid):
        with self.client.session_transaction() as state:
            state["uid"] = uid

    def test_requires_authentication(self):
        resp = self.client.get("/analytics-overview/export-excel")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.location, "/login")

    def test_owner_isolation_and_click_aggregation_without_n_plus_one(self):
        self.authenticate(1)
        statements = []
        orig_connect = sqlite3.connect

        def tracing_connect(*args, **kwargs):
            conn = orig_connect(*args, **kwargs)
            conn.set_trace_callback(statements.append)
            return conn

        with patch.object(database.sqlite3, "connect", side_effect=tracing_connect):
            resp = self.client.get("/analytics-overview/export-excel")

        self.assertEqual(resp.status_code, 200)
        self.assertIn("application/vnd.ms-excel", resp.content_type)
        self.assertIn(
            "analytics_overview.xls", resp.headers.get("Content-Disposition", "")
        )
        body = resp.get_data(as_text=True)
        self.assertIn("alpha", body)
        self.assertIn("<td>2</td>", body)
        self.assertNotIn("secret-other-user", body)
        self.assertNotIn("https://other.example", body)
        self.track_mock.assert_called_once()
        self.assertLessEqual(len(statements), 6)

    def test_honors_search_state_and_behavior_rule_filters(self):
        self.authenticate(1)

        resp_q = self.client.get("/analytics-overview/export-excel?q=alpha")
        self.assertEqual(resp_q.status_code, 200)
        q_body = resp_q.get_data(as_text=True)
        self.assertIn("alpha", q_body)
        self.assertNotIn("beta-paused", q_body)

        resp_paused = self.client.get("/analytics-overview/export-excel?state=Paused")
        self.assertEqual(resp_paused.status_code, 200)
        paused_body = resp_paused.get_data(as_text=True)
        self.assertIn("beta-paused", paused_body)
        self.assertNotIn("alpha", paused_body)

        resp_active = self.client.get("/analytics-overview/export-excel?state=Active")
        self.assertEqual(resp_active.status_code, 200)
        active_body = resp_active.get_data(as_text=True)
        self.assertIn("alpha", active_body)
        self.assertNotIn("beta-paused", active_body)

        resp_rule = self.client.get(
            "/analytics-overview/export-excel?behavior_rule=progression"
        )
        self.assertEqual(resp_rule.status_code, 200)
        rule_body = resp_rule.get_data(as_text=True)
        self.assertIn("beta-paused", rule_body)
        self.assertNotIn("alpha", rule_body)

    def test_escapes_html_and_neutralizes_spreadsheet_formulas(self):
        self.authenticate(1)
        resp = self.client.get("/analytics-overview/export-excel")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)

        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)
        self.assertIn("&#x27;=HYPERLINK(", body)
        self.assertIn("&#x27;+SUM(1,2)", body)
        self.assertIn("&#x27;@cmd|calc", body)

    def test_analytics_js_forwards_overview_filter_params(self):
        js_path = os.path.join(REPO_ROOT, "static", "js", "analytics.js")
        with open(js_path, encoding="utf-8") as fh:
            js_source = fh.read()
        self.assertIn("/analytics-overview/export-excel", js_source)
        self.assertIn("window.location.search", js_source)
        for param in ("q", "state", "behavior_rule"):
            self.assertIn(param, js_source)


if __name__ == "__main__":
    unittest.main()

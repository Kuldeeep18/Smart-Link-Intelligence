"""Authorization regression tests for link analytics and visitor exports."""

import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from flask import Flask, g, session

import admin_panel
import database
from routes import auth, links, main


class AnalyticsAuthorizationTests(unittest.TestCase):
    paths = ("/links/owned", "/links/owned/csv", "/links/owned/export-excel")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        db_path = temp.name + "/analytics.db"
        self.start_patch(patch.object(database, "DATABASE", db_path))
        database.ensure_db()
        with sqlite3.connect(db_path) as db:
            db.executescript("""
                ALTER TABLE links ADD COLUMN security_profile_id INTEGER;
                CREATE TABLE security_profiles (user_id INTEGER, is_default INT);
                INSERT INTO users (id, username, password_hash)
                    VALUES (1, 'owner', 'test'), (2, 'other', 'test');
                INSERT INTO links (id, user_id, code, primary_url, created_at)
                    VALUES (1, 1, 'owned', 'https://example.org', '2026-01-01');
                INSERT INTO visits (link_id, session_id, ip_hash, ts, ip_address)
                    VALUES (1, 'fixture', 'hash', '2026-01-01', '192.0.2.1');
                INSERT INTO user_preferences (user_id, analytics_retention)
                    VALUES (1, 0);
            """)

        app = Flask(__name__)
        app.config.update(TESTING=True, SECRET_KEY="local-test")
        app.register_blueprint(links.links_bp)
        app.register_blueprint(auth.auth_bp)
        app.register_blueprint(main.main_bp)
        app.teardown_appcontext(database.close_db)

        @app.before_request
        def load_user():
            uid = session.get("uid")
            g.user = database.query_db(
                "SELECT * FROM users WHERE id = ?", [uid], one=True
            ) if uid else None

        self.start_patch(patch.object(
            links, "render_template",
            side_effect=lambda name, **data: f"visits={data['totals']['total']}",
        ))
        self.start_patch(patch.object(admin_panel, "track_user_activity"))
        self.start_patch(patch.object(admin_panel, "log_admin_activity"))
        self.client = app.test_client()

    def start_patch(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def authenticate(self, uid=None, admin=False):
        with self.client.session_transaction() as state:
            state.clear()
            if uid is not None:
                state["uid"] = uid
            if admin:
                state[admin_panel.ADMIN_SESSION_KEY] = True

    def test_anonymous_requests_redirect_before_querying_link(self):
        for path in self.paths:
            with self.subTest(path=path), patch.object(
                links, "query_db", wraps=database.query_db
            ) as query:
                response = self.client.get(path)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response.location, "/login")
                query.assert_not_called()

    def test_other_user_is_denied_before_querying_visits(self):
        self.authenticate(uid=2)
        for path in self.paths:
            with self.subTest(path=path), patch.object(
                links, "query_db", wraps=database.query_db
            ) as query:
                response = self.client.get(path)
                self.assertEqual(response.status_code, 404)
                self.assertNotIn(b"192.0.2.1", response.data)
                self.assertEqual(query.call_count, 1)

    def test_false_admin_session_does_not_grant_access(self):
        self.authenticate(uid=2)
        with self.client.session_transaction() as state:
            state[admin_panel.ADMIN_SESSION_KEY] = False
        for path in self.paths:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 404)

    def test_missing_link_is_not_found(self):
        self.authenticate(uid=1)
        for path in self.paths:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path.replace("owned", "missing")).status_code, 404)

    def test_owner_can_view_and_export(self):
        self.authenticate(uid=1)
        self.assert_allowed()

    def test_admin_can_view_and_export_without_user_session(self):
        self.authenticate(admin=True)
        self.assert_allowed()

    def assert_allowed(self):
        for path, expected in zip(self.paths, (
            b"visits=1", b"Total Clicks,1", b"192.0.2.1",
        )):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn(expected, response.data)

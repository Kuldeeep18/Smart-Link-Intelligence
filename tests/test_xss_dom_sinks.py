
"""Regression tests for maintenance HTML escaping and DOM XSS removal (#133)."""

import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from flask import Flask, g, session

import database
from routes import auth, links, main

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class MaintenanceAndDomXssTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.cleanup_test_resources)

        db_path = os.path.join(self.temp.name, "xss_133.db")
        self.start_patch(patch.object(database, "DATABASE", db_path))

        database.ensure_db()

        # Explicitly close the SQLite connection.
        # SQLite's connection context manager does not close connections.
        db = sqlite3.connect(db_path)
        try:
            db.execute(
                """
                INSERT OR REPLACE INTO system_settings
                    (setting_key, setting_value)
                VALUES ('maintenance_message', ?)
                """,
                ('<script>alert("xss")</script><b>Scheduled</b>',),
            )
            db.commit()
        finally:
            db.close()

        app = Flask(
            __name__,
            template_folder=os.path.join(REPO_ROOT, "templates"),
            static_folder=os.path.join(REPO_ROOT, "static"),
        )
        self.app = app

        app.config.update(
            TESTING=True,
            SECRET_KEY="test-secret-133",
        )

        app.register_blueprint(links.links_bp)
        app.register_blueprint(auth.auth_bp)
        app.register_blueprint(main.main_bp)
        app.teardown_appcontext(database.close_db)

        @app.before_request
        def load_user():
            uid = session.get("uid")
            g.user = (
                database.query_db(
                    "SELECT * FROM users WHERE id = ?", [uid], one=True
                )
                if uid
                else None
            )

        self.client = app.test_client()

    def cleanup_test_resources(self):
        # Close any remaining Flask database connection.
        if hasattr(self, "app"):
            with self.app.app_context():
                database.close_db(None)

        self.temp.cleanup()

    def start_patch(self, patcher):
        mock = patcher.start()
        self.addCleanup(patcher.stop)
        return mock

    def test_maintenance_page_escapes_html_message(self):
        resp = self.client.get("/maintenance")

        self.assertEqual(resp.status_code, 200)

        body = resp.get_data(as_text=True)

        self.assertNotIn('<script>alert("xss")</script>', body)
        self.assertIn("&lt;script&gt;alert(", body)
        self.assertIn("&lt;b&gt;Scheduled&lt;/b&gt;", body)

    def test_js_helpers_avoid_unsafe_innerhtml_and_enforce_noopener(self):
        for rel_path in (
            "static/js/ads.js",
            "static/js/analytics.js",
            "static/js/landing.js",
            "static/js/analytics_details.js",
        ):
            with self.subTest(path=rel_path):
                with open(
                    os.path.join(REPO_ROOT, rel_path),
                    encoding="utf-8",
                ) as fh:
                    source = fh.read()

                if rel_path == "static/js/analytics_details.js":
                    self.assertNotIn("innerHTML", source)
                    self.assertIn("noopener noreferrer", source)
                    self.assertIn("Number.isFinite", source)

                elif rel_path == "static/js/ads.js":
                    self.assertNotIn("previewContent.innerHTML", source)
                    self.assertIn("textContent", source)

                elif rel_path == "static/js/analytics.js":
                    self.assertNotIn("alertDiv.innerHTML", source)
                    self.assertIn("showToast", source)

                elif rel_path == "static/js/landing.js":
                    self.assertNotIn("notification.innerHTML", source)
                    self.assertIn("textContent", source)

        with open(
            os.path.join(REPO_ROOT, "static", "js", "main.js"),
            encoding="utf-8",
        ) as fh:
            main_js = fh.read()

        self.assertNotIn("tr.innerHTML", main_js)
        self.assertNotIn("countryTableBody.innerHTML", main_js)


if __name__ == "__main__":
    unittest.main()

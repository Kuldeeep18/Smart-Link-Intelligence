"""Tests for wiring retention pruning into the CLI and admin panel (#164)."""

import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import admin_panel
import app as app_module
import config
import database


class PruneVisitsMaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        for module in (config, database, app_module, admin_panel):
            patcher = patch.object(module, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.flask_app.config["UPLOAD_FOLDER"] = self.tmpdir.name
        self.client = self.flask_app.test_client()

        self.alice = self._add_user("alice")
        self.bob = self._add_user("bob")
        self.alice_link = self._add_link(self.alice, "alice1")
        self.bob_link = self._add_link(self.bob, "bob123")
        for user_id in (self.alice, self.bob):
            self._set_retention(user_id, 30)
            link_id = self.alice_link if user_id == self.alice else self.bob_link
            self._add_visit(link_id, days_ago=100)
            self._add_visit(link_id, days_ago=1)

    def _sql(self, query, *args):
        conn = sqlite3.connect(self.db_path)
        try:
            rows = conn.execute(query, args).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def _add_user(self, username):
        conn = sqlite3.connect(self.db_path)
        try:
            user_id = conn.execute(
                "INSERT INTO users (username, email, password_hash) "
                "VALUES (?, ?, ?)",
                (username, f"{username}@example.com", "hash"),
            ).lastrowid
            conn.commit()
            return user_id
        finally:
            conn.close()

    def _add_link(self, user_id, code):
        conn = sqlite3.connect(self.db_path)
        try:
            link_id = conn.execute(
                "INSERT INTO links (user_id, code, primary_url, created_at) "
                "VALUES (?, ?, ?, datetime('now'))",
                (user_id, code, "https://example.com"),
            ).lastrowid
            conn.commit()
            return link_id
        finally:
            conn.close()

    def _set_retention(self, user_id, days):
        self._sql(
            "INSERT INTO user_preferences (user_id, analytics_retention) "
            "VALUES (?, ?)",
            user_id,
            days,
        )

    def _add_visit(self, link_id, days_ago):
        ts = (
            datetime.now(timezone.utc).replace(tzinfo=None)
            - timedelta(days=days_ago)
        ).strftime("%Y-%m-%d %H:%M:%S")
        self._sql(
            "INSERT INTO visits (link_id, session_id, ip_hash, ts) "
            "VALUES (?, ?, ?, ?)",
            link_id,
            "session",
            "hash",
            ts,
        )

    def _visit_count(self, link_id=None):
        if link_id is None:
            return self._sql("SELECT COUNT(*) FROM visits")[0][0]
        return self._sql(
            "SELECT COUNT(*) FROM visits WHERE link_id = ?", link_id
        )[0][0]

    def _login_admin(self):
        with self.client.session_transaction() as sess:
            sess[config.ADMIN_SESSION_KEY] = True

    def test_cli_prunes_expired_visits_for_all_users(self):
        result = self.flask_app.test_cli_runner().invoke(
            args=["prune-visits"]
        )

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Deleted 2 expired visit(s).", result.output)
        self.assertEqual(self._visit_count(), 2)

    def test_cli_user_filter_scopes_pruning(self):
        result = self.flask_app.test_cli_runner().invoke(
            args=["prune-visits", "--user-id", str(self.alice)]
        )

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("Deleted 1 expired visit(s).", result.output)
        self.assertEqual(self._visit_count(self.alice_link), 1)
        self.assertEqual(self._visit_count(self.bob_link), 2)

    def test_cli_rejects_unknown_user(self):
        result = self.flask_app.test_cli_runner().invoke(
            args=["prune-visits", "--user-id", "999999"]
        )

        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("not found", result.output)
        self.assertEqual(self._visit_count(), 4)

    def test_admin_endpoint_requires_admin_auth(self):
        response = self.client.post("/admin/maintenance/prune-visits")

        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin/login", response.location)
        self.assertEqual(self._visit_count(), 4)

    def test_admin_endpoint_prunes_and_writes_audit_log(self):
        self._login_admin()

        response = self.client.post(
            "/admin/maintenance/prune-visits",
            data={"user_id": str(self.alice)},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.get_json(),
            {"success": True, "deleted_count": 1, "user_id": self.alice},
        )
        self.assertEqual(self._visit_count(self.alice_link), 1)
        self.assertEqual(self._visit_count(self.bob_link), 2)
        rows = self._sql(
            "SELECT action, target_type, target_id, details "
            "FROM admin_activity_log WHERE action = 'prune_expired_visits'"
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1], "user")
        self.assertEqual(rows[0][2], self.alice)
        self.assertIn("Deleted 1 expired visit(s)", rows[0][3])

    def test_admin_endpoint_validates_user_id(self):
        self._login_admin()

        invalid = self.client.post(
            "/admin/maintenance/prune-visits", data={"user_id": "alice"}
        )
        missing = self.client.post(
            "/admin/maintenance/prune-visits", data={"user_id": "999999"}
        )

        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(missing.status_code, 404)
        self.assertEqual(self._visit_count(), 4)

    def test_admin_endpoint_keeps_csrf_protection(self):
        self._login_admin()
        self.flask_app.config["CSRF_ENABLED"] = True
        with self.client.session_transaction() as sess:
            sess["_csrf_token"] = "test-token"

        rejected = self.client.post("/admin/maintenance/prune-visits")
        accepted = self.client.post(
            "/admin/maintenance/prune-visits",
            headers={"X-CSRFToken": "test-token"},
        )

        self.assertEqual(rejected.status_code, 403)
        self.assertEqual(accepted.status_code, 200)
        self.assertEqual(accepted.get_json()["deleted_count"], 2)
        self.assertEqual(self._visit_count(), 2)

    def test_ensure_db_drops_legacy_duplicate_indexes(self):
        self._sql(
            "CREATE INDEX idx_visits_link_ts ON visits(link_id, ts)"
        )
        self._sql(
            "CREATE INDEX idx_visits_link_session "
            "ON visits(link_id, session_id)"
        )

        database.ensure_db()

        conn = sqlite3.connect(self.db_path)
        try:
            index_columns = {}
            for _, name, *_ in conn.execute("PRAGMA index_list(visits)"):
                columns = tuple(
                    row[2] for row in conn.execute(f"PRAGMA index_info({name})")
                )
                index_columns.setdefault(columns, []).append(name)
        finally:
            conn.close()

        self.assertEqual(
            index_columns[("link_id", "ts")], ["idx_visits_link_id_ts"]
        )
        self.assertEqual(
            index_columns[("link_id", "session_id")],
            ["idx_visits_link_id_session_id"],
        )

    def test_ensure_db_enables_wal(self):
        fresh_path = os.path.join(self.tmpdir.name, "fresh.db")
        with patch.object(database, "DATABASE", fresh_path):
            database.ensure_db()

        conn = sqlite3.connect(fresh_path)
        try:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(mode.lower(), "wal")

    def test_connect_db_does_not_run_wal_pragma(self):
        conn = MagicMock()
        with patch.object(database.sqlite3, "connect", return_value=conn):
            result = database.connect_db(self.db_path)

        self.assertIs(result, conn)
        statements = [call.args[0] for call in conn.execute.call_args_list]
        self.assertEqual(
            statements, [f"PRAGMA busy_timeout = {database.BUSY_TIMEOUT_MS}"]
        )


if __name__ == "__main__":
    unittest.main()

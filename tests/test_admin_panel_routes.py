"""Integration tests for the admin panel routes, each on an isolated tempfile DB."""

import io
import os
import sqlite3
import tempfile
import unittest
from utils import utcnow
from datetime import datetime

from werkzeug.security import generate_password_hash

import admin_panel
import app as app_module
import config
import database

MODULES = (config, database, app_module, admin_panel)

PROTECTED_GET = [
    "/admin/", "/admin/dashboard", "/admin/users", "/admin/users/1",
    "/admin/broadcast", "/admin/feedbacks", "/admin/maintenance",
    "/admin/api/stats/live", "/admin/api/activities/recent",
    "/admin/api/revenue/live", "/admin/ads", "/admin/analytics",
    "/admin/activity", "/admin/export/users", "/admin/export/revenue",
    "/admin/revenue",
]

PROTECTED_POST = [
    "/admin/users/1/delete", "/admin/users/1/toggle-premium",
    "/admin/broadcast", "/admin/maintenance", "/admin/feedbacks/1/respond",
    "/admin/feedbacks/1/status", "/admin/feedbacks/1/delete",
    "/admin/ads/1/toggle", "/admin/ads/1/delete",
]


class AdminTestCase(unittest.TestCase):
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

        self.alice = self.insert(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            "alice", "alice@example.com", "hash")
        self.bob = self.insert(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            "bob", "bob@example.com", "hash")

    def tearDown(self):
        for module, path in zip(MODULES, self.original_dbs):
            module.DATABASE = path
        self.tmpdir.cleanup()

    def sql(self, query, *args):
        conn = sqlite3.connect(self.db_path)
        try:
            rows = conn.execute(query, args).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def insert(self, query, *args):
        conn = sqlite3.connect(self.db_path)
        try:
            row_id = conn.execute(query, args).lastrowid
            conn.commit()
            return row_id
        finally:
            conn.close()

    def login_admin(self):
        with self.client.session_transaction() as sess:
            sess[config.ADMIN_SESSION_KEY] = True

    def login_user(self, client, user_id):
        with client.session_transaction() as sess:
            sess[config.USER_SESSION_KEY] = user_id


class AuthGuardTests(AdminTestCase):
    def test_anonymous_and_regular_users_are_redirected(self):
        for as_user in (False, True):
            if as_user:
                self.login_user(self.client, self.alice)
            for method, paths in (("get", PROTECTED_GET), ("post", PROTECTED_POST)):
                for path in paths:
                    with self.subTest(method=method, path=path, user=as_user):
                        response = getattr(self.client, method)(path)
                        self.assertEqual(response.status_code, 302)
                        self.assertIn("/admin/login", response.location)
        self.assertEqual(len(self.sql("SELECT id FROM users")), 2)

    def test_login_password_and_logout(self):
        from unittest.mock import patch

        with patch.dict(os.environ, {"ADMIN_PASSWORD": "test-admin-secret"}, clear=False):
            self.client.post("/admin/login", data={"password": "wrong"})
            self.assertEqual(self.client.get("/admin/dashboard").status_code, 302)

            self.client.post("/admin/login", data={"password": "test-admin-secret"})
            self.assertEqual(self.client.get("/admin/dashboard").status_code, 200)

            self.client.get("/admin/logout")
            self.assertEqual(self.client.get("/admin/dashboard").status_code, 302)

    def test_admin_pages_render(self):
        self.login_admin()
        for path in PROTECTED_GET:
            path = path.replace("/users/1", f"/users/{self.alice}")
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_bad_numeric_query_values_do_not_crash(self):
        self.login_admin()
        for path in ("/admin/users?page=abc", "/admin/users?page=-3",
                     "/admin/api/activities/recent?limit=abc"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_live_stats(self):
        self.login_admin()
        data = self.client.get("/admin/api/stats/live").get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["stats"]["total_users"], 2)
        self.assertEqual(data["stats"]["total_revenue"], 0.0)

    def test_login_required_redirects_instead_of_500(self):
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.location)

    def test_settings_and_link_analytics_redirect_anonymous_users(self):
        for path in ("/settings", "/links/demo"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 302)
                self.assertIn("/login", response.location)


class MaintenanceTests(AdminTestCase):
    def set_mode(self, on):
        data = {"maintenance_message": "Back soon"}
        if on:
            data["maintenance_mode"] = "on"
        self.assertEqual(self.client.post("/admin/maintenance", data=data).status_code, 302)

    def test_toggle_controls_visitor_redirect(self):
        self.login_admin()
        visitor = self.app.test_client()
        self.set_mode(True)

        response = visitor.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/maintenance", response.location)
        self.assertIn(b"Back soon", visitor.get("/maintenance").data)
        self.assertEqual(visitor.get("/health").status_code, 200)
        self.assertEqual(visitor.get("/admin/login").status_code, 200)

        self.set_mode(False)
        self.assertEqual(visitor.get("/").status_code, 200)

    def test_logged_in_user_is_signed_out(self):
        self.login_admin()
        self.set_mode(True)
        visitor = self.app.test_client()
        self.login_user(visitor, self.alice)
        visitor.get("/dashboard")
        with visitor.session_transaction() as sess:
            self.assertNotIn(config.USER_SESSION_KEY, sess)

    def test_admin_can_browse_site_during_maintenance(self):
        self.login_admin()
        self.set_mode(True)
        self.assertEqual(self.client.get("/").status_code, 200)

    def test_only_admin_can_open_link_analytics_during_maintenance(self):
        self.insert(
            "INSERT INTO links (user_id, code, primary_url, created_at) VALUES (?, ?, ?, ?)",
            self.alice, "abc123", "https://example.org", "2026-01-01")
        self.login_admin()
        self.set_mode(True)
        owner = self.app.test_client()
        self.login_user(owner, self.alice)

        self.assertEqual(self.client.get("/links/abc123").status_code, 200)
        response = owner.get("/links/abc123")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/maintenance", response.location)


class BroadcastTests(AdminTestCase):
    def setUp(self):
        super().setUp()
        self.login_admin()

    def send(self, **data):
        data.setdefault("message", "Hello")
        return self.client.post("/admin/broadcast", data=data)

    def rows(self):
        return self.sql("SELECT target_user_id, target_group FROM notifications ORDER BY id")

    def test_all_and_group_audiences(self):
        for audience in ("all", "free", "elite", "elite_pro"):
            self.send(audience=audience)
        self.assertEqual(
            self.rows(),
            [(None, "all"), (None, "free"), (None, "elite"), (None, "elite_pro")])

    def test_selected_users_skips_unknown_and_duplicate_ids(self):
        self.send(audience="selected",
                  user_ids=[str(self.alice), str(self.alice), "999", "x", "²"])
        self.assertEqual(self.rows(), [(self.alice, None)])

    def test_invalid_input_creates_nothing(self):
        self.send(message="   ")
        self.send(audience="selected")
        self.send(audience="vip")
        self.send(type="<script>")
        self.assertEqual(self.rows(), [])


class FeedbackTests(AdminTestCase):
    def setUp(self):
        super().setUp()
        self.login_admin()
        self.feedback = self.insert(
            "INSERT INTO feedbacks (name, email, subject, message, submitted_at) "
            "VALUES (?, ?, ?, ?, ?)",
            "Cara", "cara@example.com", "Hi", "Message", datetime.now().isoformat())

    def url(self, action, feedback_id=None):
        return f"/admin/feedbacks/{feedback_id or self.feedback}/{action}"

    def status(self):
        return self.sql("SELECT status FROM feedbacks WHERE id = ?", self.feedback)[0][0]

    def test_status_transitions(self):
        for status in ("responded", "closed", "new"):
            response = self.client.post(self.url("status"), data={"status": status})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(self.status(), status)

    def test_invalid_status_is_rejected(self):
        response = self.client.post(self.url("status"), data={"status": "reviewed"})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.status(), "new")

    def test_respond(self):
        empty = self.client.post(self.url("respond"), data={"response": " "})
        self.assertEqual(empty.status_code, 400)
        self.client.post(self.url("respond"), data={"response": "Thanks"})
        self.assertEqual(
            self.sql("SELECT status, admin_response, responded_by FROM feedbacks"),
            [("responded", "Thanks", "Admin")])

    def test_feedback_page_exposes_response_form(self):
        page = self.client.get("/admin/feedbacks?status=new")
        self.assertEqual(page.status_code, 200)
        body = page.get_data(as_text=True)
        self.assertIn(f'id="response-form-{self.feedback}"', body)
        self.assertIn('name="response"', body)
        self.assertIn('name="csrf_token"', body)
        self.assertIn('class="alert alert-danger response-error"', body)
        self.assertIn('Respond', body)

    def test_responded_page_displays_saved_response(self):
        reply = "Thank you for reporting this."
        self.assertEqual(
            self.client.post(self.url("respond"), data={"response": reply}).status_code,
            200,
        )
        page = self.client.get("/admin/feedbacks?status=responded")
        self.assertEqual(page.status_code, 200)
        body = page.get_data(as_text=True)
        self.assertIn(reply, body)
        self.assertIn("Responded", body)
        self.assertEqual(self.status(), "responded")

    def test_delete(self):
        self.assertEqual(self.client.post(self.url("delete")).status_code, 200)
        self.assertEqual(self.sql("SELECT id FROM feedbacks"), [])

    def test_missing_feedback_returns_404(self):
        for action, data in (("status", {"status": "closed"}),
                             ("respond", {"response": "x"}), ("delete", {})):
            with self.subTest(action=action):
                response = self.client.post(self.url(action, 999), data=data)
                self.assertEqual(response.status_code, 404)

    def test_page_offers_only_accepted_statuses(self):
        page = self.client.get("/admin/feedbacks").data
        self.assertIn(b'data-status="responded"', page)
        self.assertNotIn(b'data-status="reviewed"', page)


class UserManagementTests(AdminTestCase):
    def setUp(self):
        super().setUp()
        self.login_admin()

    def user_state(self):
        return self.sql(
            "SELECT is_premium, membership_tier, premium_expires_at "
            "FROM users WHERE id = ?", self.alice)[0]

    def toggle(self, **kwargs):
        return self.client.post(f"/admin/users/{self.alice}/toggle-premium", **kwargs)

    def test_activate_tier_then_deactivate(self):
        self.assertEqual(self.toggle(json={"tier": "elite_pro"}).status_code, 200)
        premium, tier, expires = self.user_state()
        self.assertEqual((premium, tier), (1, "elite_pro"))
        self.assertGreater(datetime.fromisoformat(expires), utcnow())

        self.toggle(json={"tier": None})
        self.assertEqual(self.user_state(), (0, "free", None))

    def test_missing_body_or_unknown_tier_defaults_to_elite(self):
        # The users list page sends a JSON content type with no body
        for kwargs in ({"content_type": "application/json"}, {}, {"json": {"tier": "gold"}}):
            with self.subTest(kwargs=kwargs):
                response = self.toggle(**kwargs)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json()["new_tier"], "elite")
                self.toggle()

    def test_non_object_json_payload_is_rejected(self):
        for payload in (["elite"], "elite_pro"):
            with self.subTest(payload=payload):
                response = self.toggle(json=payload)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(
                    response.get_json(),
                    {"success": False, "message": "JSON object expected"},
                )

    def test_unknown_user(self):
        response = self.client.post(
            "/admin/users/999/toggle-premium"
        )
        self.assertEqual(response.status_code, 404)


class ExpiredTierAndActivityTests(AdminTestCase):
    def setUp(self):
        super().setUp()
        self.login_admin()

    def test_expired_premium_user_detail_and_broadcast_show_effective_free_tier(self):
        from datetime import timedelta
        expired_at = (utcnow() - timedelta(days=5)).isoformat()
        self.insert(
            "UPDATE users SET is_premium = 1, membership_tier = 'elite_pro', premium_expires_at = ? WHERE id = ?",
            expired_at, self.alice,
        )

        detail_resp = self.client.get(f"/admin/users/{self.alice}")
        self.assertEqual(detail_resp.status_code, 200)
        html = detail_resp.data.decode("utf-8")
        self.assertIn("Free User", html)
        self.assertIn("Expired", html)
        self.assertIn("Grant Premium", html)
        self.assertNotIn("Remove Premium", html)

        broadcast_resp = self.client.get("/admin/broadcast")
        self.assertEqual(broadcast_resp.status_code, 200)
        b_html = broadcast_resp.data.decode("utf-8")
        self.assertIn("Free", b_html)
        self.assertNotIn("Elite_Pro", b_html)

    def test_activity_filter_populates_distinct_activity_types(self):
        self.insert(
            "INSERT INTO user_activity (user_id, activity_type, details, ip_address, timestamp) "
            "VALUES (?, ?, ?, ?, ?)",
            self.alice, "custom_export", "Exported CSV", "127.0.0.1", utcnow().isoformat(),
        )
        resp = self.client.get("/admin/activity")
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        self.assertIn('value="custom_export"', html)
        self.assertIn("Custom Export", html)


if __name__ == "__main__":
    unittest.main()

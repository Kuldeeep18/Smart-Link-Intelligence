import hashlib
import os
import sqlite3
import tempfile
import unittest
from html.parser import HTMLParser

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

import admin_panel
import app as app_module
import config
import database


class QuickCreateParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.labels = {}
        self.controls = {}
        self.in_form = False
        self.label_for = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "form":
            self.in_form = attrs.get("id") == "quickCreateModalForm"
        if self.in_form and tag in ("select", "input") and "name" in attrs:
            self.controls[attrs["name"]] = (tag, attrs)
        if self.in_form and tag == "label":
            self.label_for = attrs.get("for")

    def handle_data(self, data):
        if self.label_for and data.strip():
            self.labels[" ".join(data.split())] = self.label_for

    def handle_endtag(self, tag):
        if tag == "form":
            self.in_form = False
        if tag == "label":
            self.label_for = None


class AccessibilityTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.orig_dbs = (config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE)
        config.DATABASE = self.db_path
        database.DATABASE = self.db_path
        app_module.DATABASE = self.db_path
        admin_panel.DATABASE = self.db_path

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("alice", "alice@example.com", "hash"),
        )
        self.user_id = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        conn.execute(
            "INSERT INTO links (user_id, code, primary_url, behavior_rule, password_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?, datetime('now'))",
            (self.user_id, "pw123", "https://example.com", "password_protected", "hash"),
        )
        conn.commit()
        conn.close()

    def tearDown(self):
        config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE = self.orig_dbs
        self.tmpdir.cleanup()

    def test_auth_pages_have_associated_labels_and_accessible_buttons(self):
        for path in ("/login", "/signup"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200)
            html = resp.data.decode("utf-8")
            self.assertIn('for="username"', html)
            self.assertIn('for="password"', html)
            self.assertIn('aria-label="Show password"', html)
            self.assertIn('aria-label="Toggle navigation"', html)
            self.assertIn('for="chatInput"', html)
            self.assertIn('aria-label="Send message"', html)

    def test_base_template_closes_head_before_body(self):
        html = self.client.get("/login").get_data(as_text=True)
        self.assertRegex(html, r"</head>\s*<body\b")

    def test_quick_create_fields_and_labels(self):
        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 200)
        page = QuickCreateParser()
        page.feed(response.get_data(as_text=True))
        self.assertIn("quickCreateModal", page.ids)
        self.assertIn("modalProgressiveFields", page.ids)
        tag, rule = page.controls["behavior_rule"]
        self.assertEqual(tag, "select")
        self.assertEqual(rule["id"], "modalBehaviorRule")
        for name, label in (
            ("behavior_rule_id", "Behavior Thresholds (DDoS Protection)"),
            ("returning_url", "Returning Visitor URL"),
            ("cta_url", "CTA URL"),
        ):
            _, control = page.controls[name]
            control_id = control["id"]
            self.assertEqual(page.ids.count(control_id), 1)
            self.assertEqual(page.labels[label], control_id)

    def test_quick_create_change_handler_is_defined(self):
        html = self.client.get("/login").get_data(as_text=True)
        page = QuickCreateParser()
        page.feed(html)
        _, rule = page.controls["behavior_rule"]
        self.assertRegex(rule["onchange"], r"^\s*toggleModalFields\s*\(\s*\)")
        self.assertIn("/static/js/main.js", html)
        with self.client.get("/static/js/main.js") as response:
            script = response.get_data(as_text=True)
            self.assertRegex(script, r"window\.toggleModalFields\s*=\s*function\b")

    def test_settings_and_password_protected_pages_have_labels(self):
        pw_resp = self.client.get("/p/pw123")
        self.assertEqual(pw_resp.status_code, 200)
        self.assertIn(b'for="linkPassword"', pw_resp.data)

        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
            sess["username"] = "alice"

        settings_resp = self.client.get("/settings")
        self.assertEqual(settings_resp.status_code, 200)
        html = settings_resp.data.decode("utf-8")
        for field_id in (
            "settingsUsername",
            "settingsEmail",
            "currentPassword",
            "newPassword",
            "defaultBehavior",
            "analyticsRetention",
        ):
            self.assertIn(f'for="{field_id}"', html)
            self.assertIn(f'id="{field_id}"', html)
        self.assertIn('aria-label="Close"', html)


if __name__ == "__main__":
    unittest.main()

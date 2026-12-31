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

    def test_landing_demo_modal_has_accessible_local_showcase(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)

        self.assertIn('id="demoModal"', html)
        self.assertIn('role="dialog"', html)
        self.assertIn('aria-modal="true"', html)
        self.assertIn('aria-labelledby="demoModalTitle"', html)
        self.assertIn('id="demoModalTitle"', html)
        self.assertIn('aria-hidden="true"', html)
        self.assertIn('aria-controls="demoModal"', html)
        self.assertNotIn("dQw4w9WgXcQ", html)
        self.assertNotIn("<iframe", html)
        self.assertIn("screenshots/screenshot_dashboard.png", html)
        self.assertIn("screenshots/screenshot_redirect_modes.png", html)

        landing_script = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "static",
            "js",
            "landing.js",
        )
        with open(landing_script, encoding="utf-8") as script_file:
            script = script_file.read()
        self.assertIn("event.key === 'Escape'", script)
        self.assertIn("demoModalOpener.focus()", script)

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
            ("primary_url", "Original URL"),
            ("code", "Custom Alias (Optional)"),
            ("behavior_rule", "Behavior Rule"),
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

    def test_behavior_rules_have_associated_labels(self):
        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id

        response = self.client.get("/behavior-rules")
        self.assertEqual(response.status_code, 200)

        html = response.get_data(as_text=True)
        page = QuickCreateParser()
        page.feed(html)

        self.assertIn("createRuleModal", page.ids)
        self.assertIn("editRuleModal", page.ids)

        for field_id in (
            "create_rule_name",
            "create_returning_window",
            "create_interested_threshold",
            "create_engaged_threshold",
            "edit_rule_name",
            "edit_returning_window",
            "edit_interested",
            "edit_engaged",
        ):
            self.assertEqual(page.ids.count(field_id), 1)
            self.assertRegex(html, rf'<label\b[^>]*\bfor="{field_id}"')
            self.assertRegex(html, rf'<input\b[^>]*\bid="{field_id}"')


    def test_security_profiles_have_associated_labels(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            """UPDATE users
            SET membership_tier = 'elite_pro',
                is_premium = 1,
                premium_expires_at = datetime('now', '+30 days')
            WHERE id = ?""",
            (self.user_id,),
        )
        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id

        response = self.client.get("/ddos-protection/security-profiles")
        self.assertEqual(response.status_code, 200)

        html = response.get_data(as_text=True)
        page = QuickCreateParser()
        page.feed(html)

        self.assertIn("createProfileModal", page.ids)
        self.assertIn("editProfileModal", page.ids)

        for field_id in (
            "create_profile_name",
            "create_req_ip_min",
            "create_req_ip_hour",
            "create_req_link_min",
            "create_burst_threshold",
            "create_suspicious_threshold",
            "create_ddos_threshold",
            "create_rapid_click_limit",
            "create_health_kill_switch",
            "create_detection_window_min",
            "edit_profile_name",
            "edit_ip_min",
            "edit_ip_hour",
            "edit_link_min",
            "edit_burst",
            "edit_suspicious",
            "edit_ddos",
            "edit_rapid_click",
            "edit_health_kill",
            "edit_detection_window",
        ):
            self.assertEqual(page.ids.count(field_id), 1)
            self.assertRegex(html, rf'<label\b[^>]*\bfor="{field_id}"')
            self.assertRegex(html, rf'<input\b[^>]*\bid="{field_id}"')

    def test_create_ad_has_associated_labels(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            """UPDATE users
               SET membership_tier = 'elite_pro',
                   is_premium = 1,
                   premium_expires_at = datetime('now', '+30 days')
               WHERE id = ?""",
            (self.user_id,),
        )
        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id

        response = self.client.get("/create-ad")
        self.assertEqual(response.status_code, 200)

        html = response.get_data(as_text=True)
        page = QuickCreateParser()
        page.feed(html)

        self.assertIn("adForm", page.ids)

        for field_id in (
            "custom_ad",
            "image_ad",
            "adTitle",
            "ctaText",
            "adDescription",
            "ctaUrl",
            "adImageFile",
            "bgColor",
            "bgColorText",
            "textColor",
            "textColorText",
            "adIcon",
            "grid_position",
        ):
            self.assertEqual(page.ids.count(field_id), 1)
            self.assertRegex(html, rf'<label\b[^>]*\bfor="{field_id}"')
            self.assertRegex(html, rf'<(?:input|select|textarea)\b[^>]*\bid="{field_id}"')

    def test_icon_only_buttons_have_accessible_names(self):
        conn = sqlite3.connect(self.db_path)

        conn.execute(
            """UPDATE users
            SET membership_tier = 'elite_pro',
                is_premium = 1,
                premium_expires_at = datetime('now', '+30 days')
            WHERE id = ?""",
            (self.user_id,),
        )

        conn.execute(
            """INSERT INTO behavior_rules
            (user_id, rule_name, is_default)
            VALUES (?, ?, 0)""",
            (self.user_id, "Test Rule"),
        )

        conn.execute(
            """INSERT INTO security_profiles
            (user_id, profile_name, is_default)
            VALUES (?, ?, 0)""",
            (self.user_id, "Test Profile"),
        )

        conn.execute(
            """INSERT INTO personalized_ads
            (user_id, title, description, cta_text, cta_url)
            VALUES (?, ?, ?, ?, ?)""",
            (self.user_id, "Test Ad", "Description",
            "Click Here", "https://example.com"),
        )

        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id

        for path, labels in (
            ("/behavior-rules",
            ("Set as Default", "Edit Rule", "Delete Rule")),

            ("/ddos-protection/security-profiles",
            ("Set as Default", "Edit Profile", "Delete Profile")),

            ("/create-ad",
            ("Toggle ad status", "Delete ad")),
        ):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200)
            html = response.get_data(as_text=True)

            for label in labels:
                self.assertRegex(
                    html, rf'<button\b[^>]*\baria-label="{label}"'
                )

    def test_analytics_visitor_row_is_keyboard_accessible(self):
        conn = sqlite3.connect(self.db_path)
        link_id = conn.execute("SELECT id FROM links WHERE code = 'pw123'").fetchone()[0]
        conn.execute(
            """INSERT INTO visits
            (link_id, session_id, ip_hash, ts, ip_address)
            VALUES (?, ?, ?, datetime('now'), ?)""",
            (link_id, "sess1234", "hash1234", "127.0.0.1"),
        )
        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id

        response = self.client.get("/links/pw123")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)

        self.assertRegex(html, r'<tr\b[^>]*class="visitor-row"[^>]*\btabindex="0"')
        self.assertRegex(html, r'<tr\b[^>]*class="visitor-row"[^>]*\brole="button"')
        self.assertRegex(html, r'<tr\b[^>]*class="visitor-row"[^>]*\bonkeydown="[^"]*Enter')
        self.assertRegex(html, r'<tr\b[^>]*class="visitor-row"[^>]*\bonkeydown="[^"]*showVisitorModal\(this\)')
        self.assertRegex(html, r"""<tr\b[^>]*class="visitor-row"[^>]*\bonkeydown="[^"]*event\.key\s*===\s*' '""")
        self.assertRegex(html, r'<tr\b[^>]*class="visitor-row"[^>]*\bonkeydown="[^"]*event\.preventDefault\(\)')
        self.assertRegex(html, r'<tr\b[^>]*class="visitor-row"[^>]*\bonclick="showVisitorModal\(this\)"')

if __name__ == "__main__":
    unittest.main()

import hashlib
import os
import sqlite3
import tempfile
import unittest

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

import admin_panel
import app as app_module
import config
import database


class DeleteCleanupTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.upload_dir = os.path.join(self.tmpdir.name, "uploads")
        os.makedirs(self.upload_dir, exist_ok=True)
        self.orig_dbs = (config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE)
        config.DATABASE = self.db_path
        database.DATABASE = self.db_path
        app_module.DATABASE = self.db_path
        admin_panel.DATABASE = self.db_path

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.flask_app.config["UPLOAD_FOLDER"] = self.upload_dir
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("alice", "alice@example.com", "hash"),
        )
        self.user_id = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        conn.commit()
        conn.close()

    def tearDown(self):
        config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE = self.orig_dbs
        self.tmpdir.cleanup()

    def _login_user(self):
        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
            sess["username"] = "alice"

    def _login_admin(self):
        with self.client.session_transaction() as sess:
            sess["admin_uid"] = True

    def test_delete_behavior_rule_clears_links_behavior_rule_id(self):
        self._login_user()
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO behavior_rules (user_id, rule_name, is_default) VALUES (?, ?, ?)",
            (self.user_id, "Default", 1),
        )
        cur = conn.execute(
            "INSERT INTO behavior_rules (user_id, rule_name, is_default) VALUES (?, ?, ?)",
            (self.user_id, "Custom", 0),
        )
        rule_id = cur.lastrowid
        cur = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, behavior_rule_id, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
            (self.user_id, "abc123", "https://example.com", rule_id),
        )
        link_id = cur.lastrowid
        conn.commit()
        conn.close()

        resp = self.client.post(f"/behavior-rules/delete/{rule_id}")
        self.assertEqual(resp.status_code, 302)

        conn = sqlite3.connect(self.db_path)
        rule_val = conn.execute("SELECT behavior_rule_id FROM links WHERE id = ?", (link_id,)).fetchone()[0]
        conn.close()
        self.assertIsNone(rule_val)

    def test_delete_link_removes_ad_impressions(self):
        self._login_user()
        conn = sqlite3.connect(self.db_path)
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at) VALUES (?, ?, ?, datetime('now'))",
            (self.user_id, "del123", "https://example.com"),
        ).lastrowid
        ad_id = conn.execute(
            "INSERT INTO personalized_ads (user_id, title, description, cta_text, cta_url) VALUES (?, ?, ?, ?, ?)",
            (self.user_id, "Test Ad", "Desc", "Go", "https://example.com"),
        ).lastrowid
        conn.execute(
            "INSERT INTO ad_impressions (ad_id, link_id, user_id, ad_type, ad_position, revenue) VALUES (?, ?, ?, ?, ?, ?)",
            (ad_id, link_id, self.user_id, "custom", 1, 0.0),
        )
        conn.commit()
        conn.close()

        resp = self.client.post(f"/delete-link/{link_id}")
        self.assertEqual(resp.status_code, 200)

        conn = sqlite3.connect(self.db_path)
        count = conn.execute("SELECT COUNT(*) FROM ad_impressions WHERE link_id = ?", (link_id,)).fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

    def test_delete_ad_removes_assignments_impressions_and_unused_file(self):
        self._login_user()
        img_name = "unused_ad.png"
        img_path = os.path.join(self.upload_dir, img_name)
        with open(img_path, "wb") as f:
            f.write(b"png")

        conn = sqlite3.connect(self.db_path)
        ad_id = conn.execute(
            "INSERT INTO personalized_ads (user_id, title, description, cta_text, cta_url, image_filename) VALUES (?, ?, ?, ?, ?, ?)",
            (self.user_id, "Ad With File", "Desc", "Go", "https://example.com", img_name),
        ).lastrowid
        conn.execute(
            "INSERT INTO ad_display_assignments (ad_id, target_user_id) VALUES (?, ?)",
            (ad_id, self.user_id),
        )
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at) VALUES (?, ?, ?, datetime('now'))",
            (self.user_id, "ad123", "https://example.com"),
        ).lastrowid
        conn.execute(
            "INSERT INTO ad_impressions (ad_id, link_id, user_id, ad_type, ad_position, revenue) VALUES (?, ?, ?, ?, ?, ?)",
            (ad_id, link_id, self.user_id, "custom", 1, 0.0),
        )
        conn.commit()
        conn.close()

        resp = self.client.post(f"/delete-ad/{ad_id}")
        self.assertEqual(resp.status_code, 302)
        self.assertFalse(os.path.exists(img_path))

        conn = sqlite3.connect(self.db_path)
        assigns = conn.execute("SELECT COUNT(*) FROM ad_display_assignments WHERE ad_id = ?", (ad_id,)).fetchone()[0]
        imps = conn.execute("SELECT COUNT(*) FROM ad_impressions WHERE ad_id = ?", (ad_id,)).fetchone()[0]
        conn.close()
        self.assertEqual(assigns, 0)
        self.assertEqual(imps, 0)

    def test_admin_delete_user_removes_security_profiles_dismissals_and_assignments(self):
        self._login_admin()
        img_name = "user_ad.png"
        img_path = os.path.join(self.upload_dir, img_name)
        with open(img_path, "wb") as f:
            f.write(b"png")

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS security_profiles (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, profile_name TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT INTO security_profiles (user_id, profile_name) VALUES (?, ?)",
            (self.user_id, "Strict"),
        )
        conn.execute(
            "INSERT INTO notification_dismissals (user_id, notification_id) VALUES (?, ?)",
            (self.user_id, 1),
        )
        ad_id = conn.execute(
            "INSERT INTO personalized_ads (user_id, title, description, cta_text, cta_url, image_filename) VALUES (?, ?, ?, ?, ?, ?)",
            (self.user_id, "User Ad", "Desc", "Go", "https://example.com", img_name),
        ).lastrowid
        conn.execute(
            "INSERT INTO ad_display_assignments (ad_id, target_user_id) VALUES (?, ?)",
            (ad_id, self.user_id),
        )
        conn.commit()
        conn.close()

        resp = self.client.post(f"/admin/users/{self.user_id}/delete")
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(os.path.exists(img_path))

        conn = sqlite3.connect(self.db_path)
        sec = conn.execute("SELECT COUNT(*) FROM security_profiles WHERE user_id = ?", (self.user_id,)).fetchone()[0]
        dis = conn.execute("SELECT COUNT(*) FROM notification_dismissals WHERE user_id = ?", (self.user_id,)).fetchone()[0]
        asn = conn.execute("SELECT COUNT(*) FROM ad_display_assignments WHERE target_user_id = ? OR ad_id = ?", (self.user_id, ad_id)).fetchone()[0]
        conn.close()
        self.assertEqual(sec, 0)
        self.assertEqual(dis, 0)
        self.assertEqual(asn, 0)


if __name__ == "__main__":
    unittest.main()

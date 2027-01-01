from contextlib import contextmanager
import hashlib
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from werkzeug.security import generate_password_hash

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


class AccountDeletionCleanupTests(unittest.TestCase):
    PASSWORD = "StrongPass!123"

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.upload_dir = os.path.join(self.tmpdir.name, "uploads")
        os.makedirs(self.upload_dir, exist_ok=True)
        self.orig_dbs = (
            config.DATABASE,
            database.DATABASE,
            app_module.DATABASE,
            admin_panel.DATABASE,
        )
        config.DATABASE = self.db_path
        database.DATABASE = self.db_path
        app_module.DATABASE = self.db_path
        admin_panel.DATABASE = self.db_path

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.flask_app.config["UPLOAD_FOLDER"] = self.upload_dir
        self.client = self.flask_app.test_client()

    def tearDown(self):
        config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE = self.orig_dbs
        self.tmpdir.cleanup()

    @contextmanager
    def _db(self, *, commit=False):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            if commit:
                conn.commit()
        finally:
            conn.close()

    def _login(self, user_id, username):
        with self.client.session_transaction() as sess:
            sess["uid"] = user_id
            sess["username"] = username

    def _seed_user(self, conn, username, *, link_codes=(), notif_id=None):
        user_id = conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, f"{username}@example.com", generate_password_hash(self.PASSWORD)),
        ).lastrowid
        rule_id = conn.execute(
            "INSERT INTO behavior_rules (user_id, rule_name, is_default) VALUES (?, ?, ?)",
            (user_id, f"{username} Default", 1),
        ).lastrowid
        profile_id = conn.execute(
            "INSERT INTO security_profiles (user_id, profile_name) VALUES (?, ?)",
            (user_id, f"{username} Strict"),
        ).lastrowid

        link_ids = []
        for idx, code in enumerate(link_codes, start=1):
            # Attach behavior_rule_id and security_profile_id on the first link to cover FK links.
            rule_ref = rule_id if idx == 1 else None
            profile_ref = profile_id if idx == 1 else None
            link_id = conn.execute(
                "INSERT INTO links (user_id, code, primary_url, behavior_rule_id, security_profile_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, datetime('now'))",
                (user_id, code, f"https://example.com/{code}", rule_ref, profile_ref),
            ).lastrowid
            link_ids.append(link_id)
            conn.execute(
                "INSERT INTO visits (link_id, session_id, ip_hash, ts) "
                "VALUES (?, ?, ?, datetime('now'))",
                (link_id, f"{username}-sess-{idx}", f"{username}-ip-{idx}"),
            )
            conn.execute(
                "INSERT INTO ddos_events (link_id, event_type, severity, detected_at) "
                "VALUES (?, ?, ?, datetime('now'))",
                (link_id, "burst", idx),
            )

        ad_id = conn.execute(
            "INSERT INTO personalized_ads (user_id, title, description, cta_text, cta_url) "
            "VALUES (?, ?, ?, ?, ?)",
            (user_id, f"{username} Ad", "Desc", "Go", f"https://example.com/{username}"),
        ).lastrowid
        conn.execute(
            "INSERT INTO user_preferences (user_id, default_behavior, analytics_retention, email_notifications, auto_generate_codes) "
            "VALUES (?, ?, ?, ?, ?)",
            (user_id, "progression", 30, 0, 1),
        )
        conn.execute(
            "INSERT INTO api_keys (user_id, name, key_prefix, key_hash) VALUES (?, ?, ?, ?)",
            (user_id, f"{username} Key", f"sli_{username[:6]}", f"hash_{username}"),
        )
        conn.execute(
            "INSERT INTO user_activity (user_id, activity_type, details) VALUES (?, ?, ?)",
            (user_id, "login", f"{username} logged in"),
        )
        if notif_id is not None:
            conn.execute(
                "INSERT INTO notification_dismissals (user_id, notification_id) VALUES (?, ?)",
                (user_id, notif_id),
            )
        return {"user_id": user_id, "links": link_ids, "ad_id": ad_id}

    def _seed_full_account(self, conn, *, with_other_user=True):
        notif_id = conn.execute(
            "INSERT INTO notifications (message, type, target_group) VALUES (?, ?, ?)",
            ("System update", "info", "all"),
        ).lastrowid
        system_ad_id = conn.execute(
            "INSERT INTO personalized_ads (user_id, title, description, cta_text, cta_url) "
            "VALUES (?, ?, ?, ?, ?)",
            (None, "System Ad", "Desc", "Go", "https://example.com/sys"),
        ).lastrowid

        alice = self._seed_user(conn, "alice", link_codes=("alice1", "alice2"), notif_id=notif_id)
        conn.execute(
            "INSERT INTO ad_impressions (link_id, user_id, ad_id, ad_type, ad_position, revenue) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (alice["links"][0], alice["user_id"], system_ad_id, "large", 1, 0.05),
        )
        conn.execute(
            "INSERT INTO ad_display_assignments (ad_id, target_user_id) VALUES (?, ?)",
            (alice["ad_id"], alice["user_id"]),
        )

        data = {"alice": alice, "system_ad_id": system_ad_id, "notif_id": notif_id}
        if with_other_user:
            bob = self._seed_user(conn, "bob", link_codes=("bob1",), notif_id=notif_id)
            bob_link = bob["links"][0]
            # Cover ad_impressions linked to Alice via user_id, link_id, and ad_id respectively.
            for link_id, uid, ad_id in (
                (bob_link, alice["user_id"], system_ad_id),
                (alice["links"][1], bob["user_id"], system_ad_id),
                (bob_link, bob["user_id"], alice["ad_id"]),
                (bob_link, bob["user_id"], bob["ad_id"]),
            ):
                conn.execute(
                    "INSERT INTO ad_impressions (link_id, user_id, ad_id, ad_type, ad_position, revenue) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (link_id, uid, ad_id, "small", 1, 0.02),
                )
            # Cover ad_display_assignments in both directions plus Bob-only.
            for ad_id, target_uid in (
                (alice["ad_id"], bob["user_id"]),
                (bob["ad_id"], alice["user_id"]),
                (bob["ad_id"], bob["user_id"]),
            ):
                conn.execute(
                    "INSERT INTO ad_display_assignments (ad_id, target_user_id) VALUES (?, ?)",
                    (ad_id, target_uid),
                )
            data["bob"] = bob
        return data

    def _assert_account_counts(self, conn, account, expected):
        uid = account["user_id"]
        links = account["links"]
        ad_id = account["ad_id"]

        checks = [
            ("users", "SELECT COUNT(*) FROM users WHERE id = ?", (uid,), expected),
            ("links", "SELECT COUNT(*) FROM links WHERE user_id = ?", (uid,), expected * len(links)),
            ("personalized_ads", "SELECT COUNT(*) FROM personalized_ads WHERE user_id = ?", (uid,), expected),
            ("user_preferences", "SELECT COUNT(*) FROM user_preferences WHERE user_id = ?", (uid,), expected),
            ("api_keys", "SELECT COUNT(*) FROM api_keys WHERE user_id = ?", (uid,), expected),
            ("behavior_rules", "SELECT COUNT(*) FROM behavior_rules WHERE user_id = ?", (uid,), expected),
            ("security_profiles", "SELECT COUNT(*) FROM security_profiles WHERE user_id = ?", (uid,), expected),
            ("user_activity", "SELECT COUNT(*) FROM user_activity WHERE user_id = ?", (uid,), expected),
            ("notification_dismissals", "SELECT COUNT(*) FROM notification_dismissals WHERE user_id = ?", (uid,), expected),
            (
                "ad_display_assignments",
                "SELECT COUNT(*) FROM ad_display_assignments WHERE target_user_id = ? OR ad_id = ?",
                (uid, ad_id),
                expected,
            ),
        ]
        if links:
            placeholders = ", ".join("?" for _ in links)
            checks.extend([
                ("visits", f"SELECT COUNT(*) FROM visits WHERE link_id IN ({placeholders})", tuple(links), expected * len(links)),
                ("ddos_events", f"SELECT COUNT(*) FROM ddos_events WHERE link_id IN ({placeholders})", tuple(links), expected * len(links)),
                (
                    "ad_impressions",
                    f"SELECT COUNT(*) FROM ad_impressions WHERE user_id = ? OR link_id IN ({placeholders}) OR ad_id = ?",
                    (uid, *links, ad_id),
                    expected,
                ),
            ])
        else:
            checks.append(
                ("ad_impressions", "SELECT COUNT(*) FROM ad_impressions WHERE user_id = ? OR ad_id = ?", (uid, ad_id), expected)
            )

        for table, sql, params, want in checks:
            self.assertEqual(conn.execute(sql, params).fetchone()[0], want, f"Unexpected row count in {table}")

    def test_delete_account_cleans_all_related_tables_and_preserves_other_user(self):
        with self._db(commit=True) as conn:
            data = self._seed_full_account(conn, with_other_user=True)

        self._login(data["alice"]["user_id"], "alice")
        resp = self.client.post(
            "/settings/delete-account",
            data={"confirm_username": "alice", "confirm_password": self.PASSWORD},
        )
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.location)

        with self.client.session_transaction() as sess:
            self.assertNotIn("uid", sess)
            self.assertNotIn("username", sess)
            self.assertTrue(any("deleted successfully" in msg for _, msg in sess.get("_flashes", [])))

        with self._db() as conn:
            self._assert_account_counts(conn, data["alice"], 0)
            self._assert_account_counts(conn, data["bob"], 1)
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM personalized_ads WHERE id = ?", (data["system_ad_id"],)).fetchone()[0],
                1,
            )

    def test_delete_account_without_links_cleans_user_and_non_link_rows(self):
        with self._db(commit=True) as conn:
            notif_id = conn.execute(
                "INSERT INTO notifications (message, type, target_group) VALUES (?, ?, ?)",
                ("Notice", "info", "all"),
            ).lastrowid
            alice = self._seed_user(conn, "alice_nolinks", link_codes=(), notif_id=notif_id)
            conn.execute(
                "INSERT INTO ad_display_assignments (ad_id, target_user_id) VALUES (?, ?)",
                (alice["ad_id"], alice["user_id"]),
            )

        self._login(alice["user_id"], "alice_nolinks")
        resp = self.client.post(
            "/settings/delete-account",
            data={"confirm_username": "alice_nolinks", "confirm_password": self.PASSWORD},
        )
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.location)

        with self._db() as conn:
            self._assert_account_counts(conn, alice, 0)

    def test_delete_account_succeeds_with_foreign_keys_enabled_on_app_connection(self):
        with self._db(commit=True) as conn:
            data = self._seed_full_account(conn, with_other_user=True)

        orig_connect_db = database.connect_db

        def fk_connect_db(db=None):
            app_conn = orig_connect_db(db)
            app_conn.execute("PRAGMA foreign_keys = ON")
            return app_conn

        self._login(data["alice"]["user_id"], "alice")
        with patch.object(database, "connect_db", side_effect=fk_connect_db):
            resp = self.client.post(
                "/settings/delete-account",
                data={"confirm_username": "alice", "confirm_password": self.PASSWORD},
            )
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.location)

        with self._db() as conn:
            self._assert_account_counts(conn, data["alice"], 0)
            self._assert_account_counts(conn, data["bob"], 1)

    def test_delete_account_rolls_back_on_mid_deletion_failure(self):
        with self._db(commit=True) as conn:
            data = self._seed_full_account(conn, with_other_user=False)
            conn.execute(
                "CREATE TRIGGER fail_delete_users "
                "BEFORE DELETE ON users "
                "BEGIN "
                "SELECT RAISE(ABORT, 'simulated mid-deletion failure'); "
                "END;"
            )

        self._login(data["alice"]["user_id"], "alice")
        with self.assertRaises(sqlite3.IntegrityError) as exc_ctx:
            self.client.post(
                "/settings/delete-account",
                data={"confirm_username": "alice", "confirm_password": self.PASSWORD},
            )
        self.assertIn("simulated mid-deletion failure", str(exc_ctx.exception))

        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get("uid"), data["alice"]["user_id"])

        with self._db() as conn:
            self._assert_account_counts(conn, data["alice"], 1)

    def test_delete_account_rejects_wrong_username_and_wrong_password(self):
        with self._db(commit=True) as conn:
            data = self._seed_full_account(conn, with_other_user=False)

        alice_id = data["alice"]["user_id"]
        self._login(alice_id, "alice")

        for payload in (
            {"confirm_username": "wrong_user", "confirm_password": self.PASSWORD},
            {"confirm_username": "alice", "confirm_password": "WrongPassword!9"},
        ):
            with self.subTest(payload=payload):
                resp = self.client.post("/settings/delete-account", data=payload)
                self.assertEqual(resp.status_code, 302)
                self.assertIn("/settings", resp.location)
                with self.client.session_transaction() as sess:
                    self.assertEqual(sess.get("uid"), alice_id)

        with self._db() as conn:
            self._assert_account_counts(conn, data["alice"], 1)


if __name__ == "__main__":
    unittest.main()

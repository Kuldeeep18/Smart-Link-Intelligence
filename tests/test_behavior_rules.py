import hashlib
import os
import sqlite3
import tempfile
import unittest

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

import app as app_module
import config
import database


class BehaviorRulesFreshDbTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.orig_dbs = (config.DATABASE, database.DATABASE, app_module.DATABASE)
        config.DATABASE = self.db_path
        database.DATABASE = self.db_path
        app_module.DATABASE = self.db_path

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("newuser", "newuser@example.com", "hash"),
        )
        self.user_id = conn.execute("SELECT id FROM users WHERE username = 'newuser'").fetchone()[0]
        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
            sess["username"] = "newuser"

    def tearDown(self):
        config.DATABASE, database.DATABASE, app_module.DATABASE = self.orig_dbs
        self.tmpdir.cleanup()

    def test_behavior_rules_page_creates_default_rule_on_fresh_db(self):
        resp = self.client.get("/behavior-rules")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Default Rule", resp.data)

        conn = sqlite3.connect(self.db_path)
        rows = conn.execute(
            "SELECT rule_name, is_default FROM behavior_rules WHERE user_id = ?",
            (self.user_id,),
        ).fetchall()
        conn.close()
        self.assertEqual(rows, [("Default Rule", 1)])

    def test_deleting_default_promotes_remaining_rule(self):
        conn = sqlite3.connect(self.db_path)

        # Create the default rule.
        cursor = conn.execute(
            """
            INSERT INTO behavior_rules (user_id, rule_name, is_default)
            VALUES (?, ?, 1)
            """,
            (self.user_id, "Default Rule"),
        )
        default_rule_id = cursor.lastrowid

        # Create a non-default replacement.
        cursor = conn.execute(
            """
            INSERT INTO behavior_rules (user_id, rule_name, is_default)
            VALUES (?, ?, 0)
            """,
            (self.user_id, "Replacement Rule"),
        )
        replacement_rule_id = cursor.lastrowid

        conn.commit()
        conn.close()

        # Request deletion of the default rule.
        response = self.client.post(
            f"/behavior-rules/delete/{default_rule_id}"
        )

        self.assertEqual(response.status_code, 302)

        conn = sqlite3.connect(self.db_path)

        deleted_rule = conn.execute(
            "SELECT id FROM behavior_rules WHERE id = ?",
            (default_rule_id,),
        ).fetchone()

        replacement_rule = conn.execute(
            "SELECT is_default FROM behavior_rules WHERE id = ?",
            (replacement_rule_id,),
        ).fetchone()

        conn.close()

        self.assertIsNone(deleted_rule)
        self.assertEqual(replacement_rule[0], 1)


if __name__ == "__main__":
    unittest.main()
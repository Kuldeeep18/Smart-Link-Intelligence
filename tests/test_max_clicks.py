"""Tests for optional max_clicks cap on links (#95)."""
import hashlib, sqlite3, tempfile, unittest
from unittest.mock import patch
if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac("sha256", password, salt, 1, dklen)
import admin_panel, app as app_module, config, database
from routes.links import parse_max_clicks

class ParseMaxClicksTests(unittest.TestCase):
    def test_empty_means_no_cap(self):
        self.assertEqual(parse_max_clicks(""), (None, None))
        self.assertEqual(parse_max_clicks(None), (None, None))
    def test_valid_cap(self):
        self.assertEqual(parse_max_clicks("2"), (2, None))
    def test_zero_and_text_rejected(self):
        self.assertIsNotNone(parse_max_clicks("0")[1])
        self.assertIsNotNone(parse_max_clicks("abc")[1])

class MaxClicksRedirectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"
        for mod in (database, admin_panel, config, app_module):
            p = patch.object(mod, "DATABASE", self.db_path); p.start(); self.addCleanup(p.stop)
        self.flask_app = app_module.create_app(); self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)", ("alice", "a@example.com", "hash"))
        uid = conn.execute("SELECT id FROM users").fetchone()[0]
        self.link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, behavior_rule, created_at, max_clicks) VALUES (?, ?, ?, ?, ?, ?, datetime('now'), ?)",
            (uid, "cap2", "https://example.com", "https://example.com", "https://example.com", "standard", 2)).lastrowid
        conn.commit(); conn.close()
    def _add_visit(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO visits (link_id, session_id, ip_hash, user_agent, ts, behavior) VALUES (?, ?, ?, ?, datetime('now'), ?)",
                     (self.link_id, "s", "h", "ua", "Curious"))
        conn.commit(); conn.close()
    def test_below_cap_redirects_and_at_cap_expires(self):
        self._add_visit()
        resp = self.client.get("/r/cap2?direct=true")
        self.assertNotIn(b"click limit", resp.data)
        self._add_visit()
        resp = self.client.get("/r/cap2?direct=true")
        self.assertEqual(resp.status_code, 302)
        with self.client.session_transaction() as sess:
            flashes = [msg for _, msg in sess.get("_flashes", [])]
        self.assertTrue(any("click limit" in msg for msg in flashes))

if __name__ == "__main__":
    unittest.main()
"""Tests for optional max_clicks cap on links (#95)."""
import hashlib, sqlite3, tempfile, threading, time, unittest
from unittest.mock import patch
if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac("sha256", password, salt, 1, dklen)
import admin_panel, app as app_module, config, database
from routes.links import parse_max_clicks
from werkzeug.security import generate_password_hash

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
        self.assertEqual(resp.status_code, 410)
        self.assertIn(b"click limit", resp.data)

class MaxClicksConcurrencyTests(unittest.TestCase):
    """Simultaneous visitors must never exceed max_clicks (#268)."""

    THREADS = 20

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"
        for mod in (database, admin_panel, config, app_module):
            self._patch(patch.object(mod, "DATABASE", self.db_path))
        location = {"country": "US", "city": "Local", "latitude": 0.0,
                    "longitude": 0.0, "timezone": "UTC"}

        def slow_isp(ip):
            time.sleep(0.05)  # widen the gap between the check and the insert
            return {"isp": "Local", "hostname": "localhost", "org": "Local"}

        self._patch(patch("routes.links.get_client_ip", return_value="203.0.113.5"))
        self._patch(patch("routes.links.detect_region", return_value="Local"))
        self._patch(patch("routes.links.get_detailed_location", return_value=location))
        self._patch(patch("routes.links.get_isp_info", side_effect=slow_isp))
        self._patch(patch("rate_limiter.enforce_auth_rate_limit", return_value=None))
        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True

    def _patch(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def _add_link(self, code, password_hash=None):
        conn = sqlite3.connect(self.db_path)
        uid = conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (code, f"{code}@example.com", "hash")).lastrowid
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, "
            "behavior_rule, created_at, max_clicks, password_hash) "
            "VALUES (?, ?, ?, ?, ?, 'standard', datetime('now'), 1, ?)",
            (uid, code, "https://example.com", "https://example.com",
             "https://example.com", password_hash)).lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _assert_one_winner(self, link_id, send):
        barrier = threading.Barrier(self.THREADS)
        statuses = []

        def visit():
            client = self.flask_app.test_client()
            barrier.wait(timeout=30)
            statuses.append(send(client).status_code)

        threads = [threading.Thread(target=visit) for _ in range(self.THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        conn = sqlite3.connect(self.db_path)
        visits = conn.execute(
            "SELECT COUNT(*) FROM visits WHERE link_id = ?", (link_id,)).fetchone()[0]
        conn.close()
        self.assertEqual(visits, 1)
        self.assertEqual(sorted(statuses), [302] + [410] * (self.THREADS - 1))

    def test_direct_redirect_never_exceeds_cap(self):
        link_id = self._add_link("race")
        self._assert_one_winner(link_id, lambda c: c.get("/r/race"))

    def test_password_redirect_never_exceeds_cap(self):
        link_id = self._add_link("racepw", generate_password_hash("s3cret-pass"))
        self._assert_one_winner(
            link_id, lambda c: c.post("/p/racepw", data={"password": "s3cret-pass"}))

if __name__ == "__main__":
    unittest.main()
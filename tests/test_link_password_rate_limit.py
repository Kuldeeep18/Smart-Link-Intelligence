"""Sliding-window rate limiting tests for POST /p/<code> (#161)."""

import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

from werkzeug.security import generate_password_hash

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import admin_panel
import app as app_module
import config
import database
from rate_limiter import AuthRateLimiter, DEFAULT_AUTH_RATE_LIMITS

LOC_MOCK = {"country": "US", "city": "Local", "latitude": 0.0, "longitude": 0.0, "timezone": "UTC"}
ISP_MOCK = {"isp": "Local", "hostname": "localhost", "org": "Local"}
PASSWORD = "s3cret-password"
UA = {"User-Agent": "Mozilla/5.0"}


class FakeClock:
    def __init__(self, initial: float = 1000.0):
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class LinkPasswordRateLimitTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmpdir.cleanup)
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        for mod in (database, admin_panel, config, app_module):
            p = patch.object(mod, "DATABASE", self.db_path)
            p.start()
            self.addCleanup(p.stop)
        for target, value in (
            ("routes.links.detect_region", "Local"),
            ("routes.links.get_detailed_location", LOC_MOCK),
            ("routes.links.get_isp_info", ISP_MOCK),
        ):
            p = patch(target, return_value=value)
            p.start()
            self.addCleanup(p.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.clock = FakeClock()
        self.limiter = AuthRateLimiter(limits={"link_password": (2, 60)}, clock=self.clock)
        self.flask_app.extensions["auth_limiter"] = self.limiter
        self.client = self.flask_app.test_client()
        self.pw_hash = generate_password_hash(PASSWORD)

    def _create_user_and_link(self, tier: str, code: str) -> int:
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier) VALUES (?, ?, ?, ?)",
            (f"user_{tier}", f"{tier}@example.com", "hash", tier),
        )
        user_id = conn.execute(
            "SELECT id FROM users WHERE username = ?", (f"user_{tier}",)
        ).fetchone()[0]
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, created_at, primary_url, returning_url, cta_url, behavior_rule, password_hash) "
            "VALUES (?, ?, datetime('now'), ?, ?, ?, 'standard', ?)",
            (
                user_id,
                code,
                "https://example.com/primary",
                "https://example.com/returning",
                "https://example.com/cta",
                self.pw_hash,
            ),
        ).lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _visit_count(self, link_id: int) -> int:
        conn = sqlite3.connect(self.db_path)
        count = conn.execute("SELECT COUNT(*) FROM visits WHERE link_id = ?", (link_id,)).fetchone()[0]
        conn.close()
        return count

    def test_default_rule_registered(self):
        self.assertIn("link_password", DEFAULT_AUTH_RATE_LIMITS)

    def test_throttles_all_membership_tiers_and_skips_hash_and_visit_logging(self):
        for idx, tier in enumerate(("free", "elite", "elite_pro")):
            with self.subTest(tier=tier):
                self.limiter.reset()
                code = f"pw-{tier}"
                link_id = self._create_user_and_link(tier, code)
                ip = f"198.51.100.{idx + 1}"

                for _ in range(2):
                    resp = self.client.post(
                        f"/p/{code}",
                        data={"password": "wrong"},
                        headers=UA,
                        environ_base={"REMOTE_ADDR": ip},
                    )
                    self.assertEqual(resp.status_code, 200)

                with patch("routes.links.check_password_hash") as mock_check:
                    resp = self.client.post(
                        f"/p/{code}",
                        data={"password": PASSWORD},
                        headers=UA,
                        environ_base={"REMOTE_ADDR": ip},
                    )
                self.assertEqual(resp.status_code, 429)
                self.assertIn("Retry-After", resp.headers)
                self.assertGreaterEqual(int(resp.headers["Retry-After"]), 1)
                mock_check.assert_not_called()
                self.assertEqual(self._visit_count(link_id), 0)

    def test_resets_after_window_expires(self):
        self._create_user_and_link("free", "pw-reset")
        ip = "198.51.100.50"

        for _ in range(2):
            resp = self.client.post(
                "/p/pw-reset",
                data={"password": "wrong"},
                headers=UA,
                environ_base={"REMOTE_ADDR": ip},
            )
            self.assertEqual(resp.status_code, 200)

        blocked = self.client.post(
            "/p/pw-reset",
            data={"password": "wrong"},
            headers=UA,
            environ_base={"REMOTE_ADDR": ip},
        )
        self.assertEqual(blocked.status_code, 429)

        self.clock.advance(61)
        allowed = self.client.post(
            "/p/pw-reset?direct=true",
            data={"password": PASSWORD},
            headers=UA,
            environ_base={"REMOTE_ADDR": ip},
        )
        self.assertEqual(allowed.status_code, 302)
        self.assertEqual(allowed.headers["Location"], "/ads/pw-reset?target=https://example.com/primary")

    def test_distributed_failures_throttle_per_link_code_and_success_clears_account_bucket(self):
        self._create_user_and_link("free", "pw-dist")

        # Two wrong guesses from distinct IPs exhaust the per-link bucket.
        for ip in ("203.0.113.1", "203.0.113.2"):
            resp = self.client.post(
                "/p/pw-dist",
                data={"password": "wrong"},
                headers=UA,
                environ_base={"REMOTE_ADDR": ip},
            )
            self.assertEqual(resp.status_code, 200)

        blocked = self.client.post(
            "/p/pw-dist",
            data={"password": PASSWORD},
            headers=UA,
            environ_base={"REMOTE_ADDR": "203.0.113.3"},
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("Retry-After", blocked.headers)

        # After window expires, valid password succeeds and clears the per-link bucket.
        self.clock.advance(61)
        ok = self.client.post(
            "/p/pw-dist?direct=true",
            data={"password": PASSWORD},
            headers=UA,
            environ_base={"REMOTE_ADDR": "203.0.113.4"},
        )
        self.assertEqual(ok.status_code, 302)
        acct_key = self.limiter._account_key("link_password", "pw-dist")
        self.assertNotIn(acct_key, self.limiter._buckets)


if __name__ == "__main__":
    unittest.main()

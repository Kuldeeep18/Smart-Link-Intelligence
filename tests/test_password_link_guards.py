"""Password-protected links must honour expiry, behavior rules and DDoS checks (#20)."""
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import admin_panel
import app as app_module
import config
import database
from routes.links import _evaluate_and_persist_state
from utils import utcnow
from werkzeug.security import generate_password_hash

LOC_MOCK = {"country": "US", "city": "Local", "latitude": 0.0, "longitude": 0.0, "timezone": "UTC"}
ISP_MOCK = {"isp": "Local", "hostname": "localhost", "org": "Local"}
PASSWORD = "s3cret-pass"
UA = {"User-Agent": "Mozilla/5.0"}


class PasswordLinkGuardTests(unittest.TestCase):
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
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            """
            INSERT INTO users (
                username, email, password_hash,
                membership_tier, premium_expires_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "pro",
                "pro@example.com",
                "hash",
                "elite_pro",
                (utcnow() + timedelta(days=30)).isoformat(),
            ),
        )
        self.user_id = conn.execute(
            "SELECT id FROM users WHERE username = 'pro'"
        ).fetchone()[0]
        self.pw_hash = generate_password_hash(PASSWORD)
        conn.commit()
        conn.close()

    # -- helpers -----------------------------------------------------------
    def _add_link(self, code, password=True, **cols):
        cols.setdefault("primary_url", "https://example.com/primary")
        cols.setdefault("returning_url", "https://example.com/returning")
        cols.setdefault("cta_url", "https://example.com/cta")
        cols.setdefault("behavior_rule", "standard")
        if password:
            cols["password_hash"] = self.pw_hash
        keys = ", ".join(cols)
        marks = ", ".join("?" for _ in cols)
        conn = sqlite3.connect(self.db_path)
        link_id = conn.execute(
            f"INSERT INTO links (user_id, code, created_at, {keys}) "
            f"VALUES (?, ?, datetime('now'), {marks})",
            [self.user_id, code, *cols.values()],
        ).lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _add_visit(self, link_id):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, user_agent, ts, behavior) "
            "VALUES (?, ?, ?, ?, datetime('now'), ?)",
            (link_id, "s", "h", "ua", "Curious"),
        )
        conn.commit()
        conn.close()

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return [msg for _, msg in sess.get("_flashes", [])]

    def _unlock(self, code):
        return self.client.post(f"/p/{code}?direct=true", data={"password": PASSWORD})

    # -- expiry ------------------------------------------------------------
    def test_active_password_link_still_asks_for_password(self):
        self._add_link("active")
        resp = self.client.get("/r/active")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/p/active", resp.headers["Location"])
        page = self.client.get("/p/active")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"password protected", page.data)
        unlocked = self._unlock("active")
        self.assertEqual(unlocked.status_code, 302)
        self.assertEqual(unlocked.headers["Location"], "https://example.com/primary")

    def test_expired_password_link_expires_on_short_link(self):
        past = (utcnow() - timedelta(days=1)).isoformat()
        self._add_link("expired1", expires_at=past)
        resp = self.client.get("/r/expired1")
        self.assertEqual(resp.status_code, 410)
        self.assertIn(b"expired", resp.data)

    def test_expired_password_link_expires_on_password_page_get_and_post(self):
        past = (utcnow() - timedelta(days=1)).isoformat()
        link_id = self._add_link("expired2", expires_at=past)
        page = self.client.get("/p/expired2")
        self.assertEqual(page.status_code, 410)
        self.assertNotIn(b"password protected", page.data)
        unlocked = self._unlock("expired2")
        self.assertEqual(unlocked.status_code, 410)
        self.assertNotIn(b"example.com", unlocked.data)
        self.assertIn(b"expired", unlocked.data)
        conn = sqlite3.connect(self.db_path)
        visits = conn.execute("SELECT COUNT(*) FROM visits WHERE link_id = ?", (link_id,)).fetchone()[0]
        conn.close()
        self.assertEqual(visits, 0)

    def test_unexpired_password_link_with_future_expiry_still_works(self):
        future = (utcnow() + timedelta(days=1)).isoformat()
        self._add_link("future", expires_at=future)
        unlocked = self._unlock("future")
        self.assertEqual(unlocked.headers["Location"], "https://example.com/primary")

    def test_password_link_respects_max_clicks_cap(self):
        link_id = self._add_link("capped", max_clicks=1)
        self._add_visit(link_id)
        page = self.client.get("/p/capped")
        self.assertEqual(page.status_code, 410)
        unlocked = self._unlock("capped")
        self.assertNotIn(b"example.com", unlocked.data)
        self.assertIn(b"click limit", unlocked.data)

    # -- behavior rules ----------------------------------------------------
    def test_password_link_uses_its_own_behavior_rule(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO behavior_rules (user_id, rule_name, engaged_threshold, is_default) VALUES (?, ?, ?, 1)",
            (self.user_id, "default", 50),
        )
        custom_id = conn.execute(
            "INSERT INTO behavior_rules (user_id, rule_name, engaged_threshold, is_default) VALUES (?, ?, ?, 0)",
            (self.user_id, "custom", 1),
        ).lastrowid
        conn.commit()
        conn.close()

        # Same session visits the link once before unlocking, so per-session count is 1:
        # custom rule (engaged_threshold=1) -> Highly engaged -> cta_url;
        # default rule (engaged_threshold=50) -> Curious -> primary_url.
        self._add_link("ruled", behavior_rule_id=custom_id)
        sess_id = "ruled-session"
        with self.client.session_transaction() as sess:
            sess["sid"] = sess_id
        conn = sqlite3.connect(self.db_path)
        link_id = conn.execute("SELECT id FROM links WHERE code = 'ruled'").fetchone()[0]
        conn.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, user_agent, ts, behavior) "
            "VALUES (?, ?, ?, ?, datetime('now'), ?)",
            (link_id, sess_id, "h", "ua", "Curious"),
        )
        conn.commit()
        conn.close()

        unlocked = self._unlock("ruled")
        self.assertEqual(unlocked.status_code, 302)
        self.assertEqual(unlocked.headers["Location"], "https://example.com/cta")

    # -- DDoS / rate limiting ---------------------------------------------
    def test_password_link_is_rate_limited_like_regular_links(self):
        self._add_link("limited")
        headers = dict(UA, **{"X-Forwarded-For": "203.0.113.77"})
        ddos = self.flask_app.extensions["ddos"]
        with patch.object(ddos, "detect_ddos_attack", return_value=(False, "", 0)):
            for _ in range(61):
                resp = self.client.get("/p/limited", headers=headers)
                self.assertEqual(resp.status_code, 200)
                self.assertNotIn(b"Rate Limited", resp.data)
            blocked = self.client.get("/p/limited", headers=headers)
            self.assertIn(b"Rate Limited", blocked.data)
            blocked_post = self.client.post(
                "/p/limited?direct=true", data={"password": PASSWORD}, headers=headers
            )
            self.assertIn(b"Rate Limited", blocked_post.data)
            self.assertNotIn("example.com", blocked_post.headers.get("Location", ""))

    def test_disabled_password_link_shows_blocked_page(self):
        link_id = self._add_link("disabled")
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE links SET protection_level = 5, state = 'Inactive' WHERE id = ?", (link_id,))
        conn.commit()
        conn.close()
        ddos = self.flask_app.extensions["ddos"]
        with patch.object(ddos, "is_link_protected", return_value=(True, "disabled")):
            page = self.client.get("/p/disabled")
            self.assertIn(b"Link Disabled", page.data)
            unlocked = self._unlock("disabled")
            self.assertIn(b"Link Disabled", unlocked.data)

    # -- referrer attribution & state evaluation --------------------------
    def test_password_link_attributes_in_app_and_header_referrers(self):
        cases = [
            ("tw_ua", {"User-Agent": "Twitter for iPhone"}, "Twitter"),
            ("li_ua", {"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) [LinkedInApp]"}, "LinkedIn"),
            ("tg_ua", {"User-Agent": "Telegram/10.2 (Android)"}, "Telegram"),
            ("fb_iab", {"User-Agent": "Mozilla/5.0 [FB_IAB/FB4A;FBAV/420.0;]"}, "Facebook"),
            ("fb_msg", {"User-Agent": "Mozilla/5.0 Messenger/410.0"}, "Facebook"),
            ("fb_4a", {"User-Agent": "Mozilla/5.0 FB4A"}, "Facebook"),
            ("hdr_x", {"User-Agent": "Mozilla/5.0", "Referer": "https://x.com/thread/1"}, "Twitter"),
            ("hdr_self", {"User-Agent": "Mozilla/5.0", "Referer": "http://localhost/dashboard"}, "no referrer"),
        ]
        for code, headers, expected in cases:
            with self.subTest(code=code):
                self.flask_app.extensions["auth_limiter"].reset()
                link_id = self._add_link(f"ref_{code}")
                resp = self.client.post(
                    f"/p/ref_{code}?direct=true",
                    data={"password": PASSWORD},
                    headers=headers,
                )
                self.assertEqual(resp.status_code, 302)
                self.assertEqual(resp.headers["Location"], "https://example.com/primary")
                conn = sqlite3.connect(self.db_path)
                row = conn.execute(
                    "SELECT referrer FROM visits WHERE link_id = ?", (link_id,)
                ).fetchone()
                conn.close()
                self.assertEqual(row[0], expected)

    def test_password_link_transitions_to_high_interest(self):
        link_id = self._add_link("hotpass")
        now_iso = utcnow().isoformat()
        conn = sqlite3.connect(self.db_path)
        for idx in range(9):
            conn.execute(
                "INSERT INTO visits (link_id, session_id, ip_hash, user_agent, ts, behavior) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (link_id, f"s{idx}", f"h{idx}", "Mozilla/5.0", now_iso, "Curious"),
            )
        conn.commit()
        conn.close()

        resp = self.client.post("/p/hotpass?direct=true", data={"password": PASSWORD}, headers=UA)
        self.assertEqual(resp.status_code, 302)
        # A brand-new session stays Curious despite 9 visits from other sessions (#202).
        self.assertEqual(resp.headers["Location"], "https://example.com/primary")

        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT state, auto_disabled FROM links WHERE id = ?", (link_id,)
        ).fetchone()
        conn.close()
        self.assertEqual(tuple(row), ("High Interest", 0))

    def test_password_link_auto_disables_on_kill_switch_threshold(self):
        conn = sqlite3.connect(self.db_path)
        profile_id = conn.execute(
            "INSERT INTO security_profiles "
            "(user_id, profile_name, suspicious_threshold, ddos_threshold, health_kill_switch, is_default) "
            "VALUES (?, ?, 50, 100, 2, 0)",
            (self.user_id, "strict_kill"),
        ).lastrowid
        conn.commit()
        conn.close()

        link_id = self._add_link("killpass", security_profile_id=profile_id)
        now_iso = utcnow().isoformat()
        conn = sqlite3.connect(self.db_path)
        for idx in range(2):
            conn.execute(
                "INSERT INTO visits (link_id, session_id, ip_hash, user_agent, ts, behavior, is_suspicious) "
                "VALUES (?, ?, ?, ?, ?, ?, 1)",
                (link_id, f"s{idx}", f"h{idx}", "Mozilla/5.0", now_iso, "Curious"),
            )
        conn.commit()
        conn.close()

        resp = self.client.post("/p/killpass?direct=true", data={"password": PASSWORD}, headers=UA)
        self.assertEqual(resp.status_code, 410)
        self.assertNotIn(b"example.com", resp.data)
        self.assertIn(b"no longer active", resp.data)

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT state, auto_disabled, protection_level, ddos_detected_at FROM links WHERE id = ?",
            (link_id,),
        ).fetchone()
        conn.close()
        self.assertEqual(row["state"], "Inactive")
        self.assertEqual(row["auto_disabled"], 1)
        self.assertEqual(row["protection_level"], 5)
        self.assertIsNotNone(row["ddos_detected_at"])

    def test_missing_link_get_returns_404(self):
        resp = self.client.get("/p/unknown123")
        self.assertEqual(resp.status_code, 404)
        self.assertNotIn("example.com", resp.headers.get("Location", ""))

    def test_missing_link_post_returns_404(self):
        resp = self.client.post("/p/unknown123", data={"password": PASSWORD})
        self.assertEqual(resp.status_code, 404)
        self.assertNotIn("example.com", resp.headers.get("Location", ""))

    def test_evaluate_and_persist_state_preserves_manual_pause(self):
        link_id = self._add_link("pausedpass", state="Paused", manually_paused=1)
        with self.flask_app.app_context():
            conn = database.get_db()
            link = conn.execute("SELECT * FROM links WHERE id = ?", (link_id,)).fetchone()
            new_state = _evaluate_and_persist_state(link, utcnow(), {"health_kill_switch": 20})
            self.assertEqual(new_state, "Paused")


if __name__ == "__main__":
    unittest.main()

import os
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from utils import utcnow
from datetime import datetime, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import app as app_module
import config
import database
import ddos_protection
from utils import detect_suspicious


LOC_MOCK = {
    "country": "US",
    "city": "Local",
    "latitude": 0.0,
    "longitude": 0.0,
    "timezone": "UTC",
}
ISP_MOCK = {"isp": "Local", "hostname": "localhost", "org": "Local"}


class DDoSSecurityAndCaptchaTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.test_db = os.path.join(self.tmpdir.name, "test_smart_links.db")
        self.orig_config_db = config.DATABASE
        self.orig_database_db = database.DATABASE
        self.orig_app_db = app_module.DATABASE

        config.DATABASE = self.test_db
        database.DATABASE = self.test_db
        app_module.DATABASE = self.test_db

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.test_db)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO users (
                username, email, password_hash,
                membership_tier, premium_expires_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "elitepro",
                "elitepro@example.com",
                "hash",
                "elite_pro",
                (datetime.now().astimezone() + timedelta(days=30)).isoformat(),
            ),
        )
        self.user_id = cur.lastrowid

        cur.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at, protection_level) VALUES (?, ?, ?, ?, ?)",
            (self.user_id, "cap1", "https://example.com/one", "2026-01-01T00:00:00", 3),
        )
        self.cap_link_1 = cur.lastrowid

        cur.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at, protection_level) VALUES (?, ?, ?, ?, ?)",
            (self.user_id, "cap2", "https://example.com/two", "2026-01-01T00:00:00", 3),
        )
        self.cap_link_2 = cur.lastrowid

        cur.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at, protection_level) VALUES (?, ?, ?, ?, ?)",
            (self.user_id, "lvl4", "https://example.com/four", "2026-01-01T00:00:00", 4),
        )
        self.lvl4_link = cur.lastrowid

        cur.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at, protection_level, auto_disabled) VALUES (?, ?, ?, ?, ?, ?)",
            (self.user_id, "lvl5", "https://example.com/five", "2026-01-01T00:00:00", 5, 1),
        )
        self.lvl5_link = cur.lastrowid

        cur.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at, protection_level) VALUES (?, ?, ?, ?, ?)",
            (self.user_id, "norm1", "https://example.com/norm", "2026-01-01T00:00:00", 0),
        )
        self.norm_link = cur.lastrowid

        conn.commit()
        conn.close()

    def tearDown(self):
        config.DATABASE = self.orig_config_db
        database.DATABASE = self.orig_database_db
        app_module.DATABASE = self.orig_app_db
        try:
            self.tmpdir.cleanup()
        except PermissionError:
            pass

    def _get_csrf_token(self, html_bytes):
        text = html_bytes.decode("utf-8", errors="ignore")
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', text)
        return m.group(1) if m else None

    def _solve_question(self, html_bytes):
        text = html_bytes.decode("utf-8", errors="ignore")
        m = re.search(r"What is (\d+) ([+-]) (\d+)\?", text)
        self.assertIsNotNone(m, "Expected arithmetic CAPTCHA question in response")
        left, op, right = int(m.group(1)), m.group(2), int(m.group(3))
        return str(left + right if op == "+" else left - right)

    # 1. Spoofing protection tests
    def test_spoofed_load_test_header_does_not_bypass_rate_limit(self):
        ddos = self.flask_app.extensions["ddos"]
        headers = {"X-Load-Test": "true", "User-Agent": "Mozilla/5.0"}
        with self.flask_app.test_request_context("/r/norm1", headers=headers):
            for _ in range(61):
                allowed, status = ddos.check_rate_limit("203.0.113.50", self.norm_link)
                self.assertTrue(allowed)
                self.assertNotEqual(status, "load_test_allowed")
            allowed, status = ddos.check_rate_limit("203.0.113.50", self.norm_link)
            self.assertFalse(allowed)
            self.assertEqual(status, "rate_limited")

    def test_curl_user_agent_does_not_bypass_detection(self):
        ddos = self.flask_app.extensions["ddos"]
        with self.flask_app.test_request_context("/r/norm1", headers={"User-Agent": "curl/8.0"}):
            is_ddos, reason, level = ddos.detect_ddos_attack(self.norm_link)
            self.assertNotIn("bypass", reason)

    def test_python_requests_does_not_bypass_detect_suspicious(self):
        now = utcnow()
        visits = [
            {"ts": now.isoformat(), "ip_hash": "h1"},
            {"ts": (now - timedelta(milliseconds=10)).isoformat(), "ip_hash": "h1"},
            {"ts": (now - timedelta(seconds=5)).isoformat(), "ip_hash": "h2"},
        ]
        with self.flask_app.test_request_context("/r/norm1", headers={"User-Agent": "python-requests/2.31.0"}):
            self.assertTrue(detect_suspicious(visits, now, ip_hash="h1", rules={"rapid_click_limit": 0.1}))

    # 2. SQL window validation tests
    def test_invalid_detection_window_falls_back_safely(self):
        ddos = self.flask_app.extensions["ddos"]
        for bad_window in (0, -5, "10; DROP TABLE visits;--", 99999):
            with patch.object(ddos, "get_link_rules", return_value={
                **ddos.rate_limits,
                "detection_window_minutes": bad_window,
            }):
                with self.flask_app.app_context():
                    is_ddos, reason, level = ddos.detect_ddos_attack(self.norm_link)
                    self.assertFalse(is_ddos)
                    self.assertEqual(reason, "normal")

    # 3. Security profile validation tests
    def test_profile_validation_rejects_invalid_values(self):
        base_form = {
            "requests_per_ip_per_minute": "60",
            "requests_per_ip_per_hour": "1000",
            "requests_per_link_per_minute": "500",
            "burst_threshold": "100",
            "suspicious_threshold": "10",
            "ddos_threshold": "50",
            "rapid_click_limit": "0.1",
            "health_kill_switch": "20",
            "detection_window_minutes": "5",
        }
        # Valid form passes
        values, err = ddos_protection._validate_profile_form(base_form)
        self.assertIsNone(err)
        self.assertEqual(values["detection_window_minutes"], 5)

        # ddos_threshold <= suspicious_threshold rejected
        bad = {**base_form, "suspicious_threshold": "50", "ddos_threshold": "50"}
        _, err = ddos_protection._validate_profile_form(bad)
        self.assertIsNotNone(err)

        # Non-finite rapid_click_limit rejected
        bad_nan = {**base_form, "rapid_click_limit": "nan"}
        _, err = ddos_protection._validate_profile_form(bad_nan)
        self.assertIsNotNone(err)

        # Invalid window rejected
        bad_win = {**base_form, "detection_window_minutes": "0"}
        _, err = ddos_protection._validate_profile_form(bad_win)
        self.assertIsNotNone(err)

    def test_sanitize_stored_profile_falls_back_on_bad_values(self):
        defaults = ddos_protection.DDoSProtection(self.test_db).rate_limits
        corrupted = {
            "requests_per_ip_per_minute": -1,
            "requests_per_ip_per_hour": "bad",
            "requests_per_link_per_minute": 500,
            "burst_threshold": 100,
            "suspicious_threshold": 80,
            "ddos_threshold": 40,
            "rapid_click_limit": float("inf"),
            "health_kill_switch": 0,
            "detection_window_minutes": 9999,
        }
        sanitized = ddos_protection._sanitize_profile_row(corrupted, defaults)
        self.assertEqual(sanitized["requests_per_ip_per_minute"], defaults["requests_per_ip_per_minute"])
        self.assertEqual(sanitized["requests_per_ip_per_hour"], defaults["requests_per_ip_per_hour"])
        self.assertEqual(sanitized["suspicious_threshold"], defaults["suspicious_threshold"])
        self.assertEqual(sanitized["ddos_threshold"], defaults["ddos_threshold"])
        self.assertEqual(sanitized["rapid_click_limit"], defaults["rapid_click_limit"])
        self.assertEqual(sanitized["health_kill_switch"], defaults["health_kill_switch"])
        self.assertEqual(sanitized["detection_window_minutes"], defaults["detection_window_minutes"])

    # 4. CAPTCHA tests
    def test_captcha_flow_correct_answer_and_link_isolation(self):
        self.flask_app.config["CSRF_ENABLED"] = True
        with (
            patch("routes.links.detect_region", return_value="Local"),
            patch("routes.links.get_detailed_location", return_value=LOC_MOCK),
            patch("routes.links.get_isp_info", return_value=ISP_MOCK),
            patch("routes.links.detect_suspicious", return_value=False),
        ):
            # GET Level 3 link renders CAPTCHA
            r1 = self.client.get("/r/cap1")
            self.assertEqual(r1.status_code, 200)
            self.assertIn(b"captcha_answer", r1.data)
            csrf = self._get_csrf_token(r1.data)
            answer = self._solve_question(r1.data)

            # Missing CSRF rejected (app CSRF handler redirects or returns 400/403)
            r_no_csrf = self.client.post("/r/cap1/verify-captcha", data={"captcha_answer": answer})
            self.assertIn(r_no_csrf.status_code, (302, 400, 403))
            self.assertNotEqual(r_no_csrf.headers.get("Location"), "https://example.com/one")

            # Correct answer grants access to cap1
            r_ok = self.client.post(
                "/r/cap1/verify-captcha",
                data={"csrf_token": csrf, "captcha_answer": answer},
                follow_redirects=False,
            )
            self.assertEqual(r_ok.status_code, 302)
            r_follow = self.client.get("/r/cap1", follow_redirects=False)
            self.assertEqual(r_follow.status_code, 302)
            self.assertEqual(r_follow.headers["Location"], "https://example.com/one")

            # Challenge cannot be reused after consumption
            r_reuse = self.client.post(
                "/r/cap1/verify-captcha",
                data={"csrf_token": csrf, "captcha_answer": answer},
            )
            self.assertEqual(r_reuse.status_code, 400)

            # Verification for cap1 does NOT unlock cap2
            r_other = self.client.get("/r/cap2")
            self.assertEqual(r_other.status_code, 200)
            self.assertIn(b"captcha_answer", r_other.data)

    def test_captcha_repeated_failures_trigger_cooldown(self):
        r1 = self.client.get("/r/cap1")
        csrf = self._get_csrf_token(r1.data)

        for _ in range(4):
            r_bad = self.client.post(
                "/r/cap1/verify-captcha",
                data={"csrf_token": csrf, "captcha_answer": "9999"},
            )
            self.assertEqual(r_bad.status_code, 400)

        r_lock = self.client.post(
            "/r/cap1/verify-captcha",
            data={"csrf_token": csrf, "captcha_answer": "9999"},
        )
        self.assertEqual(r_lock.status_code, 429)

    def test_captcha_expired_challenge_rejected(self):
        r1 = self.client.get("/r/cap1")
        csrf = self._get_csrf_token(r1.data)
        answer = self._solve_question(r1.data)

        with self.client.session_transaction() as sess:
            sess["ddos_captcha"][str(self.cap_link_1)]["expires_at"] = time.time() - 10
            sess.modified = True

        r_exp = self.client.post(
            "/r/cap1/verify-captcha",
            data={"csrf_token": csrf, "captcha_answer": answer},
        )
        self.assertEqual(r_exp.status_code, 400)
        self.assertIn(b"expired", r_exp.data.lower())

    def _update_link(self, link_id, **fields):
        conn = sqlite3.connect(self.test_db)
        columns = ", ".join(f"{name} = ?" for name in fields)
        conn.execute(f"UPDATE links SET {columns} WHERE id = ?", [*fields.values(), link_id])
        conn.commit()
        conn.close()

    def _add_visit(self, link_id):
        conn = sqlite3.connect(self.test_db)
        conn.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, ts) VALUES (?, ?, ?, ?)",
            (link_id, "s1", "hash1", utcnow().isoformat()),
        )
        conn.commit()
        conn.close()

    def _assert_captcha_answer_returns_410(self, make_unavailable):
        """Solve a real challenge, make the link unavailable, then submit the answer."""
        r1 = self.client.get("/r/cap1")
        answer = self._solve_question(r1.data)
        make_unavailable()

        with self.client.session_transaction() as sess:
            before = dict(sess["ddos_captcha"][str(self.cap_link_1)])

        for submitted in ("9999", answer):
            with self.subTest(submitted=submitted):
                r = self.client.post("/r/cap1/verify-captcha", data={"captcha_answer": submitted})
                self.assertEqual(r.status_code, 410)
                self.assertNotIn(b"captcha_answer", r.data)

        # The challenge must not be rotated, consumed or charged with an attempt.
        with self.client.session_transaction() as sess:
            self.assertEqual(sess["ddos_captcha"][str(self.cap_link_1)], before)

    def test_captcha_endpoint_returns_410_for_expired_link(self):
        expired = (utcnow() - timedelta(days=1)).isoformat()
        self._assert_captcha_answer_returns_410(
            lambda: self._update_link(self.cap_link_1, expires_at=expired)
        )

    def test_captcha_endpoint_returns_410_for_click_capped_link(self):
        def reach_click_cap():
            self._update_link(self.cap_link_1, max_clicks=1)
            self._add_visit(self.cap_link_1)

        self._assert_captcha_answer_returns_410(reach_click_cap)

    def test_captcha_endpoint_returns_410_for_inactive_link(self):
        self._assert_captcha_answer_returns_410(
            lambda: self._update_link(self.cap_link_1, state="Inactive", auto_disabled=1)
        )

    def test_captcha_endpoint_returns_410_for_inactive_link_not_auto_disabled(self):
        self._assert_captcha_answer_returns_410(
            lambda: self._update_link(self.cap_link_1, state="Inactive", auto_disabled=0)
        )

    def test_captcha_endpoint_returns_410_without_a_challenge(self):
        self._update_link(self.cap_link_1, expires_at=(utcnow() - timedelta(days=1)).isoformat())
        r = self.client.post("/r/cap1/verify-captcha", data={"captcha_answer": "1"})
        self.assertEqual(r.status_code, 410)
        # No new challenge may be created for a link nobody can open.
        with self.client.session_transaction() as sess:
            self.assertNotIn(str(self.cap_link_1), sess.get("ddos_captcha", {}))

    def test_captcha_endpoint_still_works_before_expiry_and_below_click_cap(self):
        self._update_link(
            self.cap_link_1, expires_at=(utcnow() + timedelta(days=1)).isoformat(), max_clicks=2
        )
        self._add_visit(self.cap_link_1)
        answer = self._solve_question(self.client.get("/r/cap1").data)
        r = self.client.post("/r/cap1/verify-captcha", data={"captcha_answer": answer})
        self.assertEqual(r.status_code, 302)

    def test_level_4_and_5_cannot_be_bypassed_via_captcha_endpoint(self):
        r1 = self.client.get("/r/cap1")
        csrf = self._get_csrf_token(r1.data)

        r4 = self.client.post("/r/lvl4/verify-captcha", data={"csrf_token": csrf, "captcha_answer": "1"})
        self.assertEqual(r4.status_code, 403)

        r5 = self.client.post("/r/lvl5/verify-captcha", data={"csrf_token": csrf, "captcha_answer": "1"})
        self.assertEqual(r5.status_code, 403)

    def test_get_redirect_returns_403_for_level_4_and_5(self):
        r4 = self.client.get("/r/lvl4", follow_redirects=False)
        self.assertEqual(r4.status_code, 403)
        self.assertIn(b"Temporarily Unavailable", r4.data)

        r5 = self.client.get("/r/lvl5", follow_redirects=False)
        self.assertEqual(r5.status_code, 403)
        self.assertIn(b"Link Disabled", r5.data)

    def test_escalation_disable_returns_403(self):
        ddos = self.flask_app.extensions["ddos"]
        for action in ("link_disabled", "temporary_disabled"):
            with (
                patch.object(ddos, "detect_ddos_attack", return_value=(True, "flood", 5)),
                patch.object(ddos, "apply_protection", return_value=action),
            ):
                resp = self.client.get("/r/norm1", follow_redirects=False)
                self.assertEqual(resp.status_code, 403)
                self.assertIn(b"Link Protected", resp.data)

    def test_password_route_returns_403_for_disabled_and_429_for_rate_limited(self):
        conn = sqlite3.connect(self.test_db)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at, protection_level, password_hash) VALUES (?, ?, ?, ?, ?, ?)",
            (self.user_id, "pwd4", "https://example.com/p4", "2026-01-01T00:00:00", 4, "hash"),
        )
        cur.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at, protection_level, auto_disabled, password_hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (self.user_id, "pwd5", "https://example.com/p5", "2026-01-01T00:00:00", 5, 1, "hash"),
        )
        cur.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at, protection_level, password_hash) VALUES (?, ?, ?, ?, ?, ?)",
            (self.user_id, "pwdok", "https://example.com/pok", "2026-01-01T00:00:00", 0, "hash"),
        )
        conn.commit()
        conn.close()

        r4 = self.client.get("/p/pwd4", follow_redirects=False)
        self.assertEqual(r4.status_code, 403)
        self.assertIn(b"Temporarily Unavailable", r4.data)

        r5 = self.client.get("/p/pwd5", follow_redirects=False)
        self.assertEqual(r5.status_code, 403)
        self.assertIn(b"Link Disabled", r5.data)

        ddos = self.flask_app.extensions["ddos"]
        with (
            patch.object(ddos, "detect_ddos_attack", return_value=(False, "", 0)),
            patch.object(ddos, "check_rate_limit", return_value=(False, "rate_limited")),
        ):
            rr = self.client.get("/p/pwdok", follow_redirects=False)
            self.assertEqual(rr.status_code, 429)
            self.assertIn(b"Rate Limited", rr.data)

        with (
            patch.object(ddos, "detect_ddos_attack", return_value=(False, "", 0)),
            patch.object(ddos, "check_rate_limit", return_value=(False, "burst_attack")),
        ):
            rb = self.client.get("/p/pwdok", follow_redirects=False)
            self.assertEqual(rb.status_code, 403)
            self.assertIn(b"Blocked", rb.data)


if __name__ == "__main__":
    unittest.main()

import hashlib
import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

_BOOTSTRAP_TMPDIR = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
_BOOTSTRAP_DB = os.path.join(_BOOTSTRAP_TMPDIR.name, "bootstrap_auth_limiter.db")
os.environ.setdefault("SMARTLINK_DB", _BOOTSTRAP_DB)

import config  # noqa: E402
import database  # noqa: E402

_ORIG_BOOTSTRAP_CONFIG_DB = config.DATABASE
_ORIG_BOOTSTRAP_DATABASE_DB = database.DATABASE
config.DATABASE = _BOOTSTRAP_DB
database.DATABASE = _BOOTSTRAP_DB

import app as app_module  # noqa: E402
from rate_limiter import AuthRateLimiter  # noqa: E402


def tearDownModule():
    config.DATABASE = _ORIG_BOOTSTRAP_CONFIG_DB
    database.DATABASE = _ORIG_BOOTSTRAP_DATABASE_DB
    app_module.DATABASE = _ORIG_BOOTSTRAP_CONFIG_DB
    try:
        _BOOTSTRAP_TMPDIR.cleanup()
    except PermissionError:
        pass


class FakeClock:
    def __init__(self, initial: float = 1000.0):
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestAuthRateLimiterUnit(unittest.TestCase):
    def test_sliding_window_throttles_and_resets_after_expiry(self):
        clock = FakeClock()
        limiter = AuthRateLimiter(limits={"login": (3, 60)}, clock=clock, backend="memory")

        for _ in range(3):
            allowed, retry_after = limiter.check_and_record("login", "198.51.100.1", identifier="alice")
            self.assertTrue(allowed)
            self.assertEqual(retry_after, 0)

        allowed, retry_after = limiter.check_and_record("login", "198.51.100.1", identifier="alice")
        self.assertFalse(allowed)
        self.assertEqual(retry_after, 60)

        clock.advance(45)
        allowed, retry_after = limiter.check_and_record("login", "198.51.100.1", identifier="alice")
        self.assertFalse(allowed)
        self.assertEqual(retry_after, 15)

        clock.advance(16)
        allowed, retry_after = limiter.check_and_record("login", "198.51.100.1", identifier="alice")
        self.assertTrue(allowed)
        self.assertEqual(retry_after, 0)

    def test_independent_buckets_per_ip_endpoint_and_account(self):
        clock = FakeClock()
        limiter = AuthRateLimiter(
            limits={"login": (2, 60), "signup": (2, 60)}, clock=clock, backend="memory"
        )

        # Exhaust IP A on login for alice
        self.assertEqual(limiter.check_and_record("login", "203.0.113.10", "alice"), (True, 0))
        self.assertEqual(limiter.check_and_record("login", "203.0.113.10", "user2"), (True, 0))
        self.assertEqual(limiter.check_and_record("login", "203.0.113.10", "user3")[0], False)

        # Independent endpoint bucket for same IP A
        self.assertEqual(limiter.check_and_record("signup", "203.0.113.10", "new@example.com"), (True, 0))

        # Independent IP B bucket for different account bob
        self.assertEqual(limiter.check_and_record("login", "203.0.113.11", "bob"), (True, 0))

        # Per-account bucket catches distributed brute-force on same account across IPs
        self.assertEqual(limiter.check_and_record("login", "203.0.113.20", "target@example.com"), (True, 0))
        self.assertEqual(limiter.check_and_record("login", "203.0.113.21", "TARGET@example.com"), (True, 0))
        allowed, retry_after = limiter.check_and_record("login", "203.0.113.22", "target@example.com")
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)

    def test_bounded_memory_cleanup_evicts_excess_keys(self):
        clock = FakeClock()
        limiter = AuthRateLimiter(limits={"login": (2, 60)}, max_keys=10, clock=clock, backend="memory")

        for i in range(50):
            limiter.check_and_record("login", f"192.0.2.{i}")

        self.assertLessEqual(len(limiter._buckets), 10)

    def test_thread_safety_under_concurrent_requests(self):
        clock = FakeClock()
        limiter = AuthRateLimiter(limits={"login": (5, 60)}, clock=clock, backend="memory")
        results: list[bool] = []
        results_lock = threading.Lock()

        def worker():
            allowed, _ = limiter.check_and_record("login", "198.51.100.77")
            with results_lock:
                results.append(allowed)

        threads = [threading.Thread(target=worker) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(results.count(True), 5)
        self.assertEqual(results.count(False), 15)

    def test_identifiers_are_hashed_before_keying(self):
        clock = FakeClock()
        limiter = AuthRateLimiter(limits={"login": (2, 60)}, clock=clock, backend="memory")
        huge_ident = "victim+" + ("x" * 100_000) + "@example.com"

        allowed, _ = limiter.check_and_record("login", "198.51.100.5", identifier=huge_ident)
        self.assertTrue(allowed)

        expected_digest = hashlib.sha256(huge_ident.strip().lower().encode("utf-8")).hexdigest()
        acct_keys = [k for k in limiter._buckets if ":acct:" in k]
        self.assertEqual(acct_keys, [f"auth:login:acct:{expected_digest}"])
        for storage_key in limiter._buckets:
            self.assertLessEqual(len(storage_key), 84)

    def test_memory_bound_respects_custom_env_window(self):
        clock = FakeClock(initial=1000.0)
        limiter = AuthRateLimiter(
            limits={"login": (5, 60), "signup": (5, 60)},
            max_keys=10,
            clock=clock,
            backend="memory",
        )

        orig_window = os.environ.get("AUTH_LIMIT_LOGIN_WINDOW")
        try:
            os.environ["AUTH_LIMIT_LOGIN_WINDOW"] = "300"
            # Insert 1 signup key at t=1000 (window 60s -> expires at 1060)
            limiter.check_and_record("signup", "198.51.100.1")

            # Insert 9 login keys at t=1080 (custom env window 300s -> active at 1120)
            clock.advance(80.0)
            for i in range(9):
                limiter.check_and_record("login", f"192.0.2.{i}")

            # Advance to t=1120 (past base 60s login window, inside custom 300s login window)
            clock.advance(40.0)
            # Adding a 10th login key reaches 11 buckets -> must expire the stale signup bucket, keeping all login keys
            limiter.check_and_record("login", "192.0.2.9")

            self.assertEqual(len(limiter._buckets), 10)
            self.assertNotIn("auth:signup:ip:198.51.100.1", limiter._buckets)
            self.assertIn("auth:login:ip:192.0.2.0", limiter._buckets)
        finally:
            if orig_window is None:
                os.environ.pop("AUTH_LIMIT_LOGIN_WINDOW", None)
            else:
                os.environ["AUTH_LIMIT_LOGIN_WINDOW"] = orig_window


class TestAuthRateLimitingEndpoints(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.test_db = os.path.join(self.tmpdir.name, "test_auth_limiter.db")
        self.orig_config_db = config.DATABASE
        self.orig_database_db = database.DATABASE
        self.orig_app_db = app_module.DATABASE

        config.DATABASE = self.test_db
        database.DATABASE = self.test_db
        app_module.DATABASE = self.test_db

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.flask_app.config["AUTH_RATE_LIMITS"] = {
            "login": (2, 60),
            "admin_login": (2, 60),
            "signup": (2, 60),
            "forgot_password": (2, 60),
            "reset_password": (2, 60),
            "contact": (2, 60),
        }
        self.client = self.flask_app.test_client()

    def tearDown(self):
        config.DATABASE = self.orig_config_db
        database.DATABASE = self.orig_database_db
        app_module.DATABASE = self.orig_app_db
        try:
            self.tmpdir.cleanup()
        except PermissionError:
            pass

    def test_auth_limiter_registered_on_app_extensions(self):
        self.assertIn("auth_limiter", self.flask_app.extensions)
        self.assertIsInstance(self.flask_app.extensions["auth_limiter"], AuthRateLimiter)

    def test_login_and_json_429_with_retry_after_and_ip_isolation(self):
        for _ in range(2):
            r = self.client.post("/login", data={"username": "nobody", "password": "pw"})
            self.assertEqual(r.status_code, 200)

        blocked = self.client.post("/login", data={"username": "other", "password": "pw"})
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("Retry-After", blocked.headers)
        self.assertGreaterEqual(int(blocked.headers["Retry-After"]), 1)
        self.assertIn(b"Too many requests", blocked.data)

        blocked_json = self.client.post(
            "/login",
            data={"username": "other2", "password": "pw"},
            headers={"Accept": "application/json"},
        )
        self.assertEqual(blocked_json.status_code, 429)
        self.assertIn("Retry-After", blocked_json.headers)
        self.assertIn("error", blocked_json.get_json())

        # Independent IP succeeds when proxy headers are trusted
        orig_trust = config.TRUST_PROXY_HEADERS
        try:
            config.TRUST_PROXY_HEADERS = True
            allowed = self.client.post(
                "/login",
                data={"username": "freshuser", "password": "pw"},
                headers={"X-Forwarded-For": "203.0.113.99"},
            )
            self.assertEqual(allowed.status_code, 200)
        finally:
            config.TRUST_PROXY_HEADERS = orig_trust

    def test_admin_login_signup_forgot_reset_and_contact_rate_limits(self):
        # /admin/login
        for _ in range(2):
            self.assertEqual(
                self.client.post("/admin/login", data={"password": "wrong"}).status_code, 200
            )
        r_admin = self.client.post("/admin/login", data={"password": "wrong"})
        self.assertEqual(r_admin.status_code, 429)
        self.assertIn("Retry-After", r_admin.headers)

        # /signup
        for _ in range(2):
            self.assertEqual(self.client.post("/signup", data={}).status_code, 200)
        r_signup = self.client.post("/signup", data={})
        self.assertEqual(r_signup.status_code, 429)
        self.assertIn("Retry-After", r_signup.headers)

        # /forgot-password
        for _ in range(2):
            r = self.client.post("/forgot-password", data={"email": "missing@example.com"})
            self.assertIn(r.status_code, (200, 302))
        r_forgot = self.client.post("/forgot-password", data={"email": "missing2@example.com"})
        self.assertEqual(r_forgot.status_code, 429)
        self.assertIn("Retry-After", r_forgot.headers)

        # /reset-password/<token>
        for _ in range(2):
            r = self.client.post("/reset-password/bad-token", data={"password": "x", "confirm_password": "x"})
            self.assertIn(r.status_code, (200, 302))
        r_reset = self.client.post("/reset-password/bad-token", data={"password": "x", "confirm_password": "x"})
        self.assertEqual(r_reset.status_code, 429)
        self.assertIn("Retry-After", r_reset.headers)

        # /contact
        for _ in range(2):
            r = self.client.post("/contact", data={"name": "A"})
            self.assertEqual(r.status_code, 400)
        r_contact = self.client.post("/contact", data={"name": "A"})
        self.assertEqual(r_contact.status_code, 429)
        self.assertIn("Retry-After", r_contact.headers)
        self.assertFalse(r_contact.get_json()["success"])

    def test_bypass_flag_disables_throttling(self):
        self.flask_app.config["AUTH_RATE_LIMIT_BYPASS"] = True
        for _ in range(6):
            r = self.client.post("/login", data={"username": "nobody", "password": "pw"})
            self.assertEqual(r.status_code, 200)

    def test_successful_logins_do_not_lock_out_account_and_clear_failures(self):
        from werkzeug.security import generate_password_hash
        from rate_limiter import _hash_identifier

        with self.flask_app.app_context():
            database.execute_db(
                "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                ["alice", "alice@example.com", generate_password_hash("CorrectPass1!")],
            )

        orig_trust = config.TRUST_PROXY_HEADERS
        try:
            config.TRUST_PROXY_HEADERS = True
            # 1 failed login + repeated successful logins across distinct IPs must never lock out alice
            bad = self.client.post(
                "/login",
                data={"username": "alice", "password": "WrongPassword"},
                headers={"X-Forwarded-For": "203.0.113.10"},
            )
            self.assertEqual(bad.status_code, 200)

            limiter = self.flask_app.extensions["auth_limiter"]
            self.assertTrue(limiter.has_account_bucket("login", "alice"))

            for idx in range(5):
                ok = self.client.post(
                    "/login",
                    data={"username": "alice", "password": "CorrectPass1!"},
                    headers={"X-Forwarded-For": f"203.0.113.{20 + idx}"},
                    follow_redirects=False,
                )
                self.assertEqual(ok.status_code, 302)
                self.assertFalse(limiter.has_account_bucket("login", "alice"))
        finally:
            config.TRUST_PROXY_HEADERS = orig_trust

    def test_retry_after_singular_second_grammar(self):
        clock = FakeClock(initial=100.0)
        self.flask_app.extensions["auth_limiter"] = AuthRateLimiter(
            limits={"login": (1, 1)},
            clock=clock,
        )
        self.flask_app.config["AUTH_RATE_LIMITS"] = {"login": (1, 1)}

        first = self.client.post(
            "/login",
            data={"username": "nobody", "password": "pw"},
            headers={"Accept": "application/json"},
        )
        self.assertEqual(first.status_code, 200)

        second = self.client.post(
            "/login",
            data={"username": "nobody", "password": "pw"},
            headers={"Accept": "application/json"},
        )
        self.assertEqual(second.status_code, 429)
        self.assertIn("1 second.", second.get_json()["error"])

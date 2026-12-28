"""Tests for destination URL SSRF/redirect-loop safeguards, domain blocklist, and link health checker (#212)."""

import hashlib
import os
import socket
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import requests

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1, dklen
    )

import admin_panel
import app as app_module
import config
import database
import utils


def _public_addrinfo(host, port, *args, **kwargs):
    """Mock DNS resolution returning a public routable IP."""
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 80))]


def _make_response(status_code=200, headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.close = MagicMock()
    return resp


class DestinationUrlSafetyTests(unittest.TestCase):
    """Unit tests for utils.validate_destination_url."""

    def setUp(self):
        self._env_patch = patch.dict(
            os.environ,
            {
                "ALLOW_PRIVATE_LINK_TARGETS": "0",
                "BLOCKED_DESTINATION_DOMAINS": "",
            },
            clear=False,
        )
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    def test_allows_public_http_and_https_urls(self, _mock_dns):
        ok, err = utils.validate_destination_url("https://example.com/docs", link_code="abc123")
        self.assertTrue(ok)
        self.assertIsNone(err)

    def test_rejects_loopback_private_and_metadata_literals(self):
        unsafe_urls = [
            "http://127.0.0.1/admin",
            "http://127.0.0.42:8080/secret",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://localhost:5000/dashboard",
            "http://api.localhost/internal",
            "http://10.0.0.1/internal",
            "http://172.16.0.5/private",
            "http://192.168.1.10/router",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://service.local/health",
        ]
        for url in unsafe_urls:
            with self.subTest(url=url):
                ok, err = utils.validate_destination_url(url, link_code="abc123")
                self.assertFalse(ok)
                self.assertIsNotNone(err)

    def test_rejects_hostname_resolving_to_private_or_metadata_ip(self):
        for resolved_ip in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "::1"):
            with self.subTest(resolved_ip=resolved_ip):
                family = socket.AF_INET6 if ":" in resolved_ip else socket.AF_INET
                with patch(
                    "utils.socket.getaddrinfo",
                    return_value=[(family, socket.SOCK_STREAM, 6, "", (resolved_ip, 80))],
                ):
                    ok, err = utils.validate_destination_url("https://rebind.example.org/path")
                    self.assertFalse(ok)
                    self.assertIn("resolves to", err)

    def test_allow_private_link_targets_opt_in(self):
        with patch.dict(os.environ, {"ALLOW_PRIVATE_LINK_TARGETS": "1"}, clear=False):
            ok_loopback, err_loopback = utils.validate_destination_url(
                "http://127.0.0.1:8000/local-test", link_code="abc123"
            )
            self.assertTrue(ok_loopback)
            self.assertIsNone(err_loopback)

            ok_rfc1918, err_rfc1918 = utils.validate_destination_url(
                "http://192.168.1.20/app", link_code="abc123"
            )
            self.assertTrue(ok_rfc1918)
            self.assertIsNone(err_rfc1918)

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    def test_domain_blocklist_blocks_exact_and_subdomains(self, _mock_dns):
        with patch.dict(
            os.environ,
            {"BLOCKED_DESTINATION_DOMAINS": "evil.test, .phish.example.org "},
            clear=False,
        ):
            for blocked_url in (
                "https://evil.test/login",
                "https://sub.evil.test/login",
                "https://phish.example.org/",
                "https://a.b.phish.example.org/x",
            ):
                with self.subTest(url=blocked_url):
                    ok, err = utils.validate_destination_url(blocked_url)
                    self.assertFalse(ok)
                    self.assertIn("blocked", err.lower())

            # Unrelated domain with shared suffix substring is NOT blocked.
            ok_other, err_other = utils.validate_destination_url("https://not-evil.test/")
            self.assertTrue(ok_other)
            self.assertIsNone(err_other)

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    def test_rejects_self_referential_and_app_short_link_routes(self, _mock_dns):
        # Own /r/<code> redirect loop rejected even if host differs
        ok_own, err_own = utils.validate_destination_url(
            "https://short.example.com/r/loop123",
            link_code="loop123",
            app_hosts={"app.example.com"},
        )
        self.assertFalse(ok_own)
        self.assertIn("short-link", err_own)

        # Any /r/* on app's own host rejected
        ok_app, err_app = utils.validate_destination_url(
            "https://app.example.com/r/othercode",
            link_code="mycode",
            app_hosts={"app.example.com"},
        )
        self.assertFalse(ok_app)
        self.assertIn("short-link", err_app)

        # External site with /r/different-code is allowed
        ok_ext, err_ext = utils.validate_destination_url(
            "https://reddit.com/r/python",
            link_code="mycode",
            app_hosts={"app.example.com"},
        )
        self.assertTrue(ok_ext)
        self.assertIsNone(err_ext)


class LinkHealthProbeTests(unittest.TestCase):
    """Unit tests for SSRF-safe utils.probe_destination_url."""

    def setUp(self):
        self._env_patch = patch.dict(
            os.environ,
            {
                "ALLOW_PRIVATE_LINK_TARGETS": "0",
                "BLOCKED_DESTINATION_DOMAINS": "",
            },
            clear=False,
        )
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    @patch("utils.requests.request")
    def test_probe_head_200_healthy(self, mock_request, _mock_dns):
        mock_request.return_value = _make_response(200)
        res = utils.probe_destination_url("https://example.com/ok")
        self.assertEqual(res["health_status"], "healthy")
        self.assertEqual(res["last_http_status"], 200)
        self.assertIsNotNone(res["last_health_check_at"])
        mock_request.assert_called_once()
        self.assertEqual(mock_request.call_args.args[0], "HEAD")

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    @patch("utils.requests.request")
    def test_probe_head_405_falls_back_to_get(self, mock_request, _mock_dns):
        mock_request.side_effect = [_make_response(405), _make_response(200)]
        res = utils.probe_destination_url("https://example.com/no-head")
        self.assertEqual(res["health_status"], "healthy")
        self.assertEqual(res["last_http_status"], 200)
        self.assertEqual(mock_request.call_count, 2)
        self.assertEqual(mock_request.call_args_list[0].args[0], "HEAD")
        self.assertEqual(mock_request.call_args_list[1].args[0], "GET")

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    @patch("utils.requests.request")
    def test_probe_4xx_and_5xx_are_broken(self, mock_request, _mock_dns):
        for status_code in (404, 410, 500, 503):
            with self.subTest(status_code=status_code):
                mock_request.return_value = _make_response(status_code)
                res = utils.probe_destination_url("https://example.com/missing")
                self.assertEqual(res["health_status"], "broken")
                self.assertEqual(res["last_http_status"], status_code)

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    @patch("utils.requests.request", side_effect=requests.Timeout("timed out"))
    def test_probe_timeout_is_unreachable(self, _mock_request, _mock_dns):
        res = utils.probe_destination_url("https://example.com/slow")
        self.assertEqual(res["health_status"], "unreachable")
        self.assertIsNone(res["last_http_status"])

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    @patch("utils.requests.request")
    def test_probe_follows_safe_redirect_chain(self, mock_request, _mock_dns):
        mock_request.side_effect = [
            _make_response(302, {"Location": "https://example.org/final"}),
            _make_response(200),
        ]
        res = utils.probe_destination_url("https://example.com/start")
        self.assertEqual(res["health_status"], "healthy")
        self.assertEqual(res["last_http_status"], 200)
        self.assertEqual(mock_request.call_count, 2)

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    @patch("utils.requests.request")
    def test_probe_blocks_unsafe_redirect_hop_without_requesting_it(self, mock_request, _mock_dns):
        for unsafe_target in (
            "http://127.0.0.1/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal",
        ):
            with self.subTest(unsafe_target=unsafe_target):
                mock_request.reset_mock()
                mock_request.return_value = _make_response(302, {"Location": unsafe_target})
                res = utils.probe_destination_url("https://example.com/redir")
                self.assertEqual(res["health_status"], "unreachable")
                self.assertIsNone(res["last_http_status"])
                # Only the initial public URL was requested; the unsafe redirect hop was NEVER requested.
                mock_request.assert_called_once()
                self.assertEqual(mock_request.call_args.args[1], "https://example.com/redir")


class LinkSafeguardsRouteCliUiTests(unittest.TestCase):
    """Integration tests across /create, /update-link, /api/v1/links, CLI check-links, and UI."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"

        for mod in (database, admin_panel, config, app_module):
            p = patch.object(mod, "DATABASE", self.db_path)
            p.start()
            self.addCleanup(p.stop)

        self._env_patch = patch.dict(
            os.environ,
            {
                "ALLOW_PRIVATE_LINK_TARGETS": "0",
                "BLOCKED_DESTINATION_DOMAINS": "blocked.example",
            },
            clear=False,
        )
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("alice", "alice@example.com", "hash"),
        )
        conn.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            ("bob", "bob@example.com", "hash"),
        )
        self.alice_id = conn.execute(
            "SELECT id FROM users WHERE username = 'alice'"
        ).fetchone()[0]
        self.bob_id = conn.execute(
            "SELECT id FROM users WHERE username = 'bob'"
        ).fetchone()[0]

        self.alice_link_id = conn.execute(
            """
            INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, behavior_rule, created_at)
            VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
            """,
            (
                self.alice_id,
                "alice1",
                "https://alice.example.com/page",
                "https://alice.example.com/page",
                "https://alice.example.com/page",
                "standard",
            ),
        ).lastrowid
        self.bob_link_id = conn.execute(
            """
            INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, behavior_rule, created_at)
            VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
            """,
            (
                self.bob_id,
                "bob1",
                "https://bob.example.com/broken",
                "https://bob.example.com/broken",
                "https://bob.example.com/broken",
                "standard",
            ),
        ).lastrowid

        self.api_token = "sli_test_token_212"
        token_hash = hashlib.sha256(self.api_token.encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO api_keys (user_id, name, key_prefix, key_hash, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
            (self.alice_id, "test-key", "sli_test", token_hash),
        )
        conn.commit()
        conn.close()

    def _login_as(self, user_id, username):
        with self.client.session_transaction() as sess:
            sess["uid"] = user_id
            sess["username"] = username
            sess["csrf_token"] = "test-csrf-token"

    def _csrf_headers(self):
        return {"X-CSRF-Token": "test-csrf-token", "X-Requested-With": "XMLHttpRequest"}

    def _api_headers(self):
        return {"Authorization": f"Bearer {self.api_token}"}

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    def test_create_route_rejects_ssrf_blocked_and_self_loop(self, _mock_dns):
        self._login_as(self.alice_id, "alice")
        for code, bad_url in (
            ("ssrf1", "http://127.0.0.1:8080/admin"),
            ("meta1", "http://169.254.169.254/latest/meta-data/"),
            ("blk1", "https://sub.blocked.example/offer"),
            ("loop1", "https://short.example.com/r/loop1"),
        ):
            with self.subTest(code=code, bad_url=bad_url):
                resp = self.client.post(
                    "/create",
                    data={
                        "primary_url": bad_url,
                        "code": code,
                        "csrf_token": "test-csrf-token",
                    },
                    follow_redirects=False,
                )
                self.assertEqual(resp.status_code, 302)
                conn = sqlite3.connect(self.db_path)
                row = conn.execute("SELECT id FROM links WHERE code = ?", (code,)).fetchone()
                conn.close()
                self.assertIsNone(row)

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    def test_update_link_rejects_unsafe_urls_and_resets_health_on_valid_change(self, _mock_dns):
        self._login_as(self.alice_id, "alice")

        # Seed existing health status on alice1
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "UPDATE links SET health_status = 'healthy', last_http_status = 200, last_health_check_at = '2026-01-01T00:00:00' WHERE id = ?",
            (self.alice_link_id,),
        )
        conn.commit()
        conn.close()

        for bad_url in (
            "http://127.0.0.1/secret",
            "http://169.254.169.254/latest/meta-data/",
            "https://blocked.example/bad",
            "https://anyhost.example.com/r/alice1",
        ):
            with self.subTest(bad_url=bad_url):
                resp = self.client.post(
                    "/update-link",
                    json={"id": self.alice_link_id, "primary_url": bad_url},
                    headers=self._csrf_headers(),
                )
                self.assertEqual(resp.status_code, 400)
                self.assertFalse(resp.get_json()["success"])

        # Valid update resets stale health metadata
        ok_resp = self.client.post(
            "/update-link",
            json={"id": self.alice_link_id, "primary_url": "https://alice.example.com/new-target"},
            headers=self._csrf_headers(),
        )
        self.assertEqual(ok_resp.status_code, 200)
        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT primary_url, health_status, last_http_status, last_health_check_at FROM links WHERE id = ?",
            (self.alice_link_id,),
        ).fetchone()
        conn.close()
        self.assertEqual(row[0], "https://alice.example.com/new-target")
        self.assertIsNone(row[1])
        self.assertIsNone(row[2])
        self.assertIsNone(row[3])

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    def test_api_v1_create_and_patch_enforce_safeguards(self, _mock_dns):
        # POST /api/v1/links rejects private/blocked/self-loop URLs
        for payload in (
            {"primary_url": "http://127.0.0.1/internal", "code": "api_ssrf"},
            {"primary_url": "https://blocked.example/x", "code": "api_blk"},
            {"primary_url": "https://s.example.com/r/api_loop", "code": "api_loop"},
        ):
            with self.subTest(payload=payload):
                resp = self.client.post("/api/v1/links", json=payload, headers=self._api_headers())
                self.assertEqual(resp.status_code, 400)

        # Valid POST succeeds and includes health fields
        create_resp = self.client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com/api-ok", "code": "apiok1"},
            headers=self._api_headers(),
        )
        self.assertEqual(create_resp.status_code, 201)
        link_json = create_resp.get_json()["link"]
        self.assertIn("health_status", link_json)
        self.assertIn("last_http_status", link_json)
        self.assertIn("last_health_check_at", link_json)

        # PATCH /api/v1/links/<code> rejects self-loop and private IP
        patch_resp = self.client.patch(
            "/api/v1/links/apiok1",
            json={"primary_url": "https://any.example.com/r/apiok1"},
            headers=self._api_headers(),
        )
        self.assertEqual(patch_resp.status_code, 400)

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    @patch("utils.requests.request")
    def test_cli_check_links_updates_db_and_reports_summary(self, mock_request, _mock_dns):
        def fake_request(method, url, **kwargs):
            if "alice.example.com" in url:
                return _make_response(200)
            return _make_response(404)

        mock_request.side_effect = fake_request

        runner = self.flask_app.test_cli_runner()
        result = runner.invoke(args=["check-links"])
        self.assertEqual(result.exit_code, 0, msg=result.output)
        self.assertIn("Checked 2 link(s): 1 healthy, 1 broken, 0 unreachable.", result.output)

        conn = sqlite3.connect(self.db_path)
        alice_row = conn.execute(
            "SELECT health_status, last_http_status, last_health_check_at FROM links WHERE id = ?",
            (self.alice_link_id,),
        ).fetchone()
        bob_row = conn.execute(
            "SELECT health_status, last_http_status, last_health_check_at FROM links WHERE id = ?",
            (self.bob_link_id,),
        ).fetchone()
        conn.close()

        self.assertEqual(alice_row[0], "healthy")
        self.assertEqual(alice_row[1], 200)
        self.assertIsNotNone(alice_row[2])

        self.assertEqual(bob_row[0], "broken")
        self.assertEqual(bob_row[1], 404)
        self.assertIsNotNone(bob_row[2])

    @patch("utils.socket.getaddrinfo", side_effect=_public_addrinfo)
    @patch("utils.requests.request")
    def test_owner_check_health_endpoint_and_overview_badge(self, mock_request, _mock_dns):
        mock_request.return_value = _make_response(200)
        self._login_as(self.alice_id, "alice")

        # Non-owner gets 403
        forbidden = self.client.post(
            f"/links/{self.bob_link_id}/check-health",
            headers=self._csrf_headers(),
        )
        self.assertEqual(forbidden.status_code, 403)

        # Missing link gets 404
        missing = self.client.post(
            "/links/999999/check-health",
            headers=self._csrf_headers(),
        )
        self.assertEqual(missing.status_code, 404)

        # Owner gets 200 JSON with updated health metadata
        ok_resp = self.client.post(
            f"/links/{self.alice_link_id}/check-health",
            headers=self._csrf_headers(),
        )
        self.assertEqual(ok_resp.status_code, 200)
        payload = ok_resp.get_json()
        self.assertTrue(payload["success"])
        self.assertEqual(payload["health_status"], "healthy")
        self.assertEqual(payload["last_http_status"], 200)

        # Analytics overview renders the health badge and check-health button
        overview = self.client.get("/analytics-overview")
        self.assertEqual(overview.status_code, 200)
        html_body = overview.get_data(as_text=True)
        self.assertIn("Healthy (200)", html_body)
        self.assertIn("check-health-btn", html_body)


if __name__ == "__main__":
    unittest.main()

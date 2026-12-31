"""Tests for GET /api/links/<code_or_id>/export-csv and dashboard Export CSV UI (#180)."""

import csv
import hashlib
import io
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from html.parser import HTMLParser
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from flask import template_rendered

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)

import admin_panel
import app as app_module
import config
import database
from rate_limiter import ApiKeyRateLimiter
from routes import links as links_module


class LinkClickAnalyticsCsvExportTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmpdir.cleanup)
        self.db_path = os.path.join(self.tmpdir.name, "click_csv_export.db")
        for mod in (database, admin_panel, config, app_module):
            patcher = patch.object(mod, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = self._conn()
        for name in ("alice", "bob"):
            conn.execute(
                "INSERT INTO users (username, email, password_hash, membership_tier) VALUES (?, ?, ?, 'elite_pro')",
                (name, f"{name}@example.com", "hash"),
            )
        self.alice = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        self.bob = conn.execute("SELECT id FROM users WHERE username = 'bob'").fetchone()[0]
        conn.execute(
            "INSERT INTO user_preferences (user_id, analytics_retention) VALUES (?, 0), (?, 0)",
            (self.alice, self.bob),
        )
        conn.commit()
        conn.close()

    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _login(self, user_id, username="alice"):
        with self.client.session_transaction() as sess:
            sess.clear()
            sess[config.USER_SESSION_KEY] = user_id
            sess["username"] = username

    def _login_admin(self):
        with self.client.session_transaction() as sess:
            sess.clear()
            sess[config.ADMIN_SESSION_KEY] = True

    def _add_link(self, owner_id, code, primary_url="https://example.com"):
        conn = self._conn()
        link_id = conn.execute(
            """
            INSERT INTO links (user_id, code, primary_url, behavior_rule, state, created_at)
            VALUES (?, ?, ?, 'standard', 'Active', datetime('now'))
            """,
            (owner_id, code, primary_url),
        ).lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _add_visit(
        self,
        link_id,
        *,
        ts="2026-06-15T10:30:00",
        referrer="https://google.com",
        user_agent="Mozilla/5.0 Chrome/120.0",
        browser="Chrome (120.0)",
        os_name="Windows 10/11",
        country="United States",
    ):
        conn = self._conn()
        conn.execute(
            """
            INSERT INTO visits (
                link_id, session_id, ip_hash, ts, referrer, user_agent, browser, os, country
            ) VALUES (?, 'sess-1', 'hash-1', ?, ?, ?, ?, ?, ?)
            """,
            (link_id, ts, referrer, user_agent, browser, os_name, country),
        )
        conn.commit()
        conn.close()

    def _create_api_key(self, user_id, raw_token, revoked=False):
        key_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        revoked_at = "2026-01-01T00:00:00" if revoked else None
        conn = self._conn()
        conn.execute(
            """
            INSERT INTO api_keys (user_id, name, key_prefix, key_hash, revoked_at)
            VALUES (?, 'test-key', ?, ?, ?)
            """,
            (user_id, raw_token[:8], key_hash, revoked_at),
        )
        conn.commit()
        conn.close()

    def _parse_csv(self, response):
        raw_text = response.get_data(as_text=True)
        return raw_text, list(csv.reader(io.StringIO(raw_text, newline="")))

    # -- Core CSV export behavior -------------------------------------------

    def test_date_filter_parity_across_detail_and_all_three_export_formats(self):
        link_id = self._add_link(self.alice, "window")
        for day in ("2025-01-01", "2025-01-02T00:00:00", "2025-01-03T23:59:59",
                    "2025-01-04T00:00:00", "2024-11-10"):
            self._add_visit(link_id, ts=day, browser=None)
        self._login(self.alice)
        cases = (
            ({}, 0, 5),
            ({"start": "2025-01-02", "end": "2025-01-03"}, 0, 2),
            ({"start": "2024-10-01", "end": "2024-10-31"}, 0, 0),
            ({"days": "7"}, 0, 4),
            ({"days": "30"}, 0, 4),
            ({"days": "90"}, 0, 5),
            ({"start": "2024-11-01", "end": "2025-01-03"}, 2, 1),
        )
        for args, retention, expected in cases:
            with closing(self._conn()) as conn:
                conn.execute("UPDATE user_preferences SET analytics_retention = ? WHERE user_id = ?",
                             (retention, self.alice))
                conn.commit()
            with self.subTest(args=args, retention=retention), patch.object(
                links_module, "utcnow", return_value=datetime(2025, 1, 5)
            ), patch.object(database, "datetime", wraps=datetime) as clock:
                clock.now.return_value = datetime(2025, 1, 5, tzinfo=timezone.utc)
                totals = {}

                def capture(sender, template, context, **extra):
                    totals.update(context["totals"])

                with template_rendered.connected_to(capture, self.flask_app):
                    detail = self.client.get("/links/window", query_string=args)
                with self.subTest(format="detail"):
                    self.assertEqual(detail.status_code, 200)
                    self.assertEqual(totals["total"], expected)
                    self.assertEqual(totals["unique_visitors"], 1 if expected else 0)

                summary = self.client.get("/links/window/csv", query_string=dict(args, tz="visitor"))
                with self.subTest(format="summary CSV"):
                    self.assertEqual(summary.status_code, 200)
                    _, rows = self._parse_csv(summary)
                    self.assertIn(["Summary", "Total Clicks", str(expected)], rows)
                    hourly = [int(count) for category, _, count in rows
                              if category == "Hourly (Visitor Local Time)"]
                    self.assertEqual(sum(hourly), expected)

                api = self.client.get("/api/links/window/export-csv", query_string=args)
                with self.subTest(format="API CSV"):
                    self.assertEqual(api.status_code, 200)
                    self.assertEqual(len(self._parse_csv(api)[1]) - 1, expected)
                excel = self.client.get("/links/window/export-excel", query_string=args)
                with self.subTest(format="Excel"):
                    self.assertEqual(excel.status_code, 200)
                    self.assertIn("application/vnd.ms-excel", excel.content_type)
                    self.assertIn(f"Total Records: {expected}</p>", excel.get_data(as_text=True))

    def test_overview_renders_retained_clicks_and_unique_visitors(self):
        link_id = self._add_link(self.alice, "window")
        self._add_visit(link_id, ts="2025-01-01T12:00:00")
        self._add_visit(link_id, ts="2025-01-03T12:00:00")
        self._add_visit(link_id, ts="2025-01-03T13:00:00")
        self._login(self.alice)
        with patch.object(database, "retention_cutoff", return_value="2025-01-02 00:00:00"):
            response = self.client.get("/analytics-overview?sort=clicks")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertRegex(html, r">1</h4>\s*<small>Unique Visitors</small>")
        self.assertIn("<th>Clicks</th>", html)
        self.assertRegex(html, r">window</code>\s*</td>\s*<td>2</td>")
        self.assertIn('id="overviewDailyClicksChart"', html)
        self.assertIn('/analytics-overview/export-csv', html)

    def test_detail_download_links_keep_the_selected_range_and_csv_timezone(self):
        self._add_link(self.alice, "window")
        self._login(self.alice)
        expected_paths = {"/links/window/csv", "/api/links/window/export-csv",
                          "/links/window/export-excel"}
        for active in ({"days": "30"}, {"start": "2025-01-02", "end": "2025-01-03"}):
            with self.subTest(active=active):
                urls = {}

                class DownloadLinks(HTMLParser):
                    def handle_starttag(self, tag, attrs):
                        for name, value in attrs:
                            if name in ("href", "data-export-url") and value:
                                target = urlsplit(value)
                                if target.path in expected_paths:
                                    urls[target.path] = parse_qs(target.query)

                response = self.client.get("/links/window", query_string=dict(active, tz="visitor"))
                self.assertEqual(response.status_code, 200)
                DownloadLinks().feed(response.get_data(as_text=True))
                self.assertEqual(urls.keys(), expected_paths)
                for path, query in urls.items():
                    with self.subTest(path=path):
                        for key, value in active.items():
                            self.assertEqual(query.get(key), [value])
                        if path.endswith("/csv"):
                            self.assertEqual(query.get("tz"), ["visitor"])

    def test_invalid_date_windows_return_400_across_detail_and_exports(self):
        self._add_link(self.alice, "window")
        self._login(self.alice)
        for path in ("/links/window", "/links/window/csv", "/api/links/window/export-csv",
                     "/links/window/export-excel"):
            for query in ("days=8", "days=", "days=seven", "start=2025-01-01",
                          "end=2025-01-03", "start=2025-02-30&end=2025-03-01",
                          "start=2025-01-03&end=2025-01-02",
                          "days=7&start=2025-01-01&end=2025-01-03",
                          "days=7&days=30", "start=20250101&end=2025-01-03",
                          "start=2025-01-01&end=9999-12-31"):
                with self.subTest(path=path, query=query):
                    self.assertEqual(self.client.get(f"{path}?{query}").status_code, 400)

    def test_successful_csv_export_by_code_and_by_id(self):
        link_id = self._add_link(self.alice, "launch-2026")
        self._add_visit(
            link_id,
            ts="2026-06-15T09:00:00",
            referrer="https://github.com",
            user_agent="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
            browser="Safari (17.0)",
            os_name="macOS 10.15",
            country="Canada",
        )
        self._add_visit(
            link_id,
            ts="2026-06-15T11:45:00",
            referrer="LinkedIn",
            user_agent="Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0",
            browser="Firefox (128.0)",
            os_name="Linux",
            country="Germany",
        )

        self._login(self.alice, "alice")

        for identifier in ("launch-2026", str(link_id)):
            with self.subTest(identifier=identifier):
                resp = self.client.get(f"/api/links/{identifier}/export-csv")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.headers.get("Content-Type"), "text/csv; charset=utf-8")
                self.assertIn(
                    'attachment; filename="link-analytics-launch-2026.csv"',
                    resp.headers.get("Content-Disposition", ""),
                )
                self.assertEqual(resp.headers.get("Cache-Control"), "no-store")

                raw, rows = self._parse_csv(resp)
                self.assertIn("\r\n", raw)
                self.assertEqual(
                    rows[0],
                    ["Timestamp", "Referrer", "User Agent", "Browser", "OS", "Country"],
                )
                self.assertEqual(len(rows), 3)
                # Ordered newest first
                self.assertEqual(
                    rows[1],
                    [
                        "2026-06-15T11:45:00",
                        "LinkedIn",
                        "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0",
                        "Firefox (128.0)",
                        "Linux",
                        "Germany",
                    ],
                )
                self.assertEqual(
                    rows[2],
                    [
                        "2026-06-15T09:00:00",
                        "https://github.com",
                        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
                        "Safari (17.0)",
                        "macOS 10.15",
                        "Canada",
                    ],
                )

    def test_empty_analytics_returns_header_only_csv(self):
        self._add_link(self.alice, "empty-link")
        self._login(self.alice, "alice")

        resp = self.client.get("/api/links/empty-link/export-csv")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("Content-Type"), "text/csv; charset=utf-8")
        _, rows = self._parse_csv(resp)
        self.assertEqual(
            rows,
            [["Timestamp", "Referrer", "User Agent", "Browser", "OS", "Country"]],
        )

    def test_missing_values_do_not_break_csv_generation(self):
        link_id = self._add_link(self.alice, "null-fields")
        self._add_visit(
            link_id,
            ts="2026-06-16T12:00:00",
            referrer=None,
            user_agent=None,
            browser=None,
            os_name=None,
            country=None,
        )
        self._login(self.alice, "alice")

        resp = self.client.get("/api/links/null-fields/export-csv")
        self.assertEqual(resp.status_code, 200)
        _, rows = self._parse_csv(resp)
        self.assertEqual(rows[1], ["2026-06-16T12:00:00", "", "", "", "", ""])

    # -- Authentication, authorization & missing links ----------------------

    def test_unauthenticated_request_returns_401_without_querying_link(self):
        self._add_link(self.alice, "private-link")
        with patch.object(links_module, "query_db", wraps=database.query_db) as spy:
            resp = self.client.get("/api/links/private-link/export-csv")
        self.assertEqual(resp.status_code, 401)
        self.assertIn("error", resp.get_json())
        spy.assert_not_called()

    def test_missing_or_invalid_link_returns_404(self):
        self._login(self.alice, "alice")
        for invalid in ("does-not-exist", "99999999", "0"):
            with self.subTest(invalid=invalid):
                resp = self.client.get(f"/api/links/{invalid}/export-csv")
                self.assertEqual(resp.status_code, 404)
                self.assertEqual(resp.get_json()["error"], "Link not found")

    def test_other_user_cannot_export_foreign_link_analytics(self):
        alice_link_id = self._add_link(self.alice, "alice-secret")
        self._add_visit(alice_link_id, referrer="https://secret.internal", country="France")

        self._login(self.bob, "bob")
        for identifier in ("alice-secret", str(alice_link_id)):
            with self.subTest(identifier=identifier):
                resp = self.client.get(f"/api/links/{identifier}/export-csv")
                self.assertEqual(resp.status_code, 403)
                self.assertEqual(resp.get_json()["error"], "Forbidden")
                self.assertNotIn(b"secret.internal", resp.data)
                self.assertNotIn(b"France", resp.data)

    def test_admin_session_can_export_link_analytics(self):
        link_id = self._add_link(self.alice, "admin-view")
        self._add_visit(link_id, country="Japan")

        self._login_admin()
        resp = self.client.get("/api/links/admin-view/export-csv")
        self.assertEqual(resp.status_code, 200)
        _, rows = self._parse_csv(resp)
        self.assertEqual(rows[1][5], "Japan")

    def test_bearer_api_key_authentication_and_revocation(self):
        link_id = self._add_link(self.alice, "api-link")
        self._add_visit(link_id, country="India")
        self._create_api_key(self.alice, "sli_valid_token_123456")
        self._create_api_key(self.alice, "sli_revoked_token_999", revoked=True)
        self._create_api_key(self.bob, "sli_bob_token_777777")

        ok = self.client.get(
            "/api/links/api-link/export-csv",
            headers={"Authorization": "Bearer sli_valid_token_123456"},
        )
        self.assertEqual(ok.status_code, 200)
        _, rows = self._parse_csv(ok)
        self.assertEqual(rows[1][5], "India")

        revoked = self.client.get(
            "/api/links/api-link/export-csv",
            headers={"Authorization": "Bearer sli_revoked_token_999"},
        )
        self.assertEqual(revoked.status_code, 401)

        other = self.client.get(
            "/api/links/api-link/export-csv",
            headers={"Authorization": "Bearer sli_bob_token_777777"},
        )
        self.assertEqual(other.status_code, 403)

    def test_bearer_export_shares_api_v1_quota_and_sends_rate_limit_headers(self):
        link_id = self._add_link(self.alice, "quota-link")
        self._add_visit(link_id, country="India")
        self._create_api_key(self.alice, "sli_quota_token_123456")
        fake_now = [1000.0]
        self.flask_app.extensions["api_limiter"] = ApiKeyRateLimiter(
            max_requests=2,
            window_seconds=60,
            clock=lambda: fake_now[0],
        )
        headers = {"Authorization": "Bearer sli_quota_token_123456"}

        first = self.client.get("/api/v1/links", headers=headers)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.headers.get("X-RateLimit-Limit"), "2")
        self.assertEqual(first.headers.get("X-RateLimit-Remaining"), "1")

        exported = self.client.get("/api/links/quota-link/export-csv", headers=headers)
        self.assertEqual(exported.status_code, 200)
        self.assertEqual(exported.headers.get("X-RateLimit-Limit"), "2")
        self.assertEqual(exported.headers.get("X-RateLimit-Remaining"), "0")
        _, rows = self._parse_csv(exported)
        self.assertEqual(rows[1][5], "India")

        blocked = self.client.get("/api/links/quota-link/export-csv", headers=headers)
        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(blocked.headers.get("X-RateLimit-Limit"), "2")
        self.assertEqual(blocked.headers.get("X-RateLimit-Remaining"), "0")
        self.assertEqual(blocked.headers.get("Retry-After"), "60")
        self.assertEqual(blocked.get_json()["retry_after"], 60)
        self.assertNotIn(b"India", blocked.data)

        blocked_api = self.client.get("/api/v1/links", headers=headers)
        self.assertEqual(blocked_api.status_code, 429)

        fake_now[0] += 60.1
        restored = self.client.get("/api/links/quota-link/export-csv", headers=headers)
        self.assertEqual(restored.status_code, 200)
        self.assertEqual(restored.headers.get("X-RateLimit-Remaining"), "1")

    def test_session_export_has_no_api_rate_limit_headers(self):
        link_id = self._add_link(self.alice, "session-link")
        self._add_visit(link_id, country="India")
        self.flask_app.extensions["api_limiter"] = ApiKeyRateLimiter(
            max_requests=1,
            window_seconds=60,
            clock=lambda: 1000.0,
        )
        self._login(self.alice)

        for _ in range(2):
            resp = self.client.get("/api/links/session-link/export-csv")
            self.assertEqual(resp.status_code, 200)
            self.assertIsNone(resp.headers.get("X-RateLimit-Limit"))
            self.assertIsNone(resp.headers.get("X-RateLimit-Remaining"))

    # -- RFC 4180 escaping & CSV formula injection protection ---------------

    def test_rfc4180_escaping_for_commas_quotes_and_newlines(self):
        link_id = self._add_link(self.alice, "escape-check")
        self._add_visit(
            link_id,
            ts="2026-06-17T08:15:30",
            referrer='https://example.com/?q="hello,world"&line=1\nline=2',
            user_agent='Agent/1.0 (OS, "Quoted")\nMultiline',
            browser='Browser, "Special"',
            os_name="Linux\nUbuntu, 24.04",
            country='Korea, "South"',
        )
        self._login(self.alice, "alice")

        resp = self.client.get("/api/links/escape-check/export-csv")
        self.assertEqual(resp.status_code, 200)
        raw, rows = self._parse_csv(resp)

        # Verify RFC 4180 doubled quotes in raw output
        self.assertIn('""hello,world""', raw)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1][0], "2026-06-17T08:15:30")
        self.assertEqual(rows[1][1], 'https://example.com/?q="hello,world"&line=1\nline=2')
        self.assertEqual(rows[1][2], 'Agent/1.0 (OS, "Quoted")\nMultiline')
        self.assertEqual(rows[1][3], 'Browser, "Special"')
        self.assertEqual(rows[1][4], "Linux\nUbuntu, 24.04")
        self.assertEqual(rows[1][5], 'Korea, "South"')

    def test_formula_injection_neutralized_across_all_user_controlled_fields(self):
        link_id = self._add_link(self.alice, "formula-check")
        self._add_visit(
            link_id,
            ts="2026-06-18T14:00:00",
            referrer='=HYPERLINK("https://evil.example","Click")',
            user_agent="+cmd|' /C calc'!A0",
            browser="-2+3+cmd|' /C calc'!A0",
            os_name="@SUM(1+1)*cmd|' /C calc'!A0",
            country="=1+1",
        )
        self._add_visit(
            link_id,
            ts="2026-06-18T13:00:00",
            referrer="  =leading-space",
            user_agent="\t+tab-prefix",
            browser="\n-newline-prefix",
            os_name="\r@cr-prefix",
            country="\u00a0=nbsp-prefix",
        )
        self._login(self.alice, "alice")

        resp = self.client.get("/api/links/formula-check/export-csv")
        self.assertEqual(resp.status_code, 200)
        _, rows = self._parse_csv(resp)

        self.assertEqual(len(rows), 3)
        # First row: direct =, +, -, @ prefixes; valid timestamp untouched
        self.assertEqual(rows[1][0], "2026-06-18T14:00:00")
        self.assertEqual(rows[1][1], '\'=HYPERLINK("https://evil.example","Click")')
        self.assertEqual(rows[1][2], "'+cmd|' /C calc'!A0")
        self.assertEqual(rows[1][3], "'-2+3+cmd|' /C calc'!A0")
        self.assertEqual(rows[1][4], "'@SUM(1+1)*cmd|' /C calc'!A0")
        self.assertEqual(rows[1][5], "'=1+1")

        # Second row: whitespace-prefixed formula variants
        self.assertEqual(rows[2][0], "2026-06-18T13:00:00")
        self.assertEqual(rows[2][1], "'  =leading-space")
        self.assertEqual(rows[2][2], "'\t+tab-prefix")
        self.assertEqual(rows[2][3], "'\n-newline-prefix")
        self.assertEqual(rows[2][4], "'\r@cr-prefix")
        self.assertEqual(rows[2][5], "'\u00a0=nbsp-prefix")

    # -- Frontend template rendering & Node JS client tests -----------------

    def test_dashboard_and_analytics_templates_render_export_csv_button(self):
        self._add_link(self.alice, "ui-demo")
        self._login(self.alice, "alice")

        dashboard_resp = self.client.get("/dashboard")
        self.assertEqual(dashboard_resp.status_code, 200)
        dashboard_html = dashboard_resp.get_data(as_text=True)
        self.assertIn("export-link-analytics-csv-btn", dashboard_html)
        self.assertIn('data-export-url="/api/links/ui-demo/export-csv"', dashboard_html)
        self.assertIn('data-export-code="ui-demo"', dashboard_html)
        self.assertIn("/static/js/link_analytics_csv_export.js", dashboard_html)

        analytics_resp = self.client.get("/links/ui-demo")
        self.assertEqual(analytics_resp.status_code, 200)
        analytics_html = analytics_resp.get_data(as_text=True)
        self.assertIn('id="exportLinkAnalyticsCsvBtn"', analytics_html)
        self.assertIn('data-export-url="/api/links/ui-demo/export-csv"', analytics_html)
        self.assertIn("/static/js/link_analytics_csv_export.js", analytics_html)

        overview_resp = self.client.get("/analytics-overview")
        self.assertEqual(overview_resp.status_code, 200)
        overview_html = overview_resp.get_data(as_text=True)
        self.assertIn("export-link-analytics-csv-btn", overview_html)
        self.assertIn('data-export-url="/api/links/ui-demo/export-csv"', overview_html)
        self.assertIn("/static/js/link_analytics_csv_export.js", overview_html)

    def test_frontend_csv_export_js_suite_if_node_available(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js not available")
        test_path = os.path.join(REPO_ROOT, "tests", "test_link_analytics_csv_export_client.mjs")
        result = subprocess.run(
            [node, "--test", test_path],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + "\n" + result.stderr)


if __name__ == "__main__":
    unittest.main()

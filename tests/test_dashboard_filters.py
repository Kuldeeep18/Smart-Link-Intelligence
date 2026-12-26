"""Dashboard regression tests for Smart Link Intelligence #92."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from flask import template_rendered

import admin_panel
import app as app_module
import config
import database


class DashboardHTML(HTMLParser):
    def __init__(self):
        super().__init__()
        self.controls = set()
        self.page_links = []

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag in ("input", "select"):
            self.controls.add(fields.get("name"))
        if tag == "a" and fields.get("href"):
            url = urlsplit(fields["href"])
            params = parse_qs(url.query)
            if url.path in ("", "/dashboard") and "page" in params:
                self.page_links.append(params)


class DashboardFilterTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = str(Path(directory.name) / "dashboard.db")
        for module in (config, database, app_module, admin_panel):
            override = patch.object(module, "DATABASE", self.path)
            override.start()
            self.addCleanup(override.stop)

        self.app = app_module.create_app()
        self.app.config.update(TESTING=True, SECRET_KEY="test-only")
        self.client = self.app.test_client()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executemany(
                "INSERT INTO users (id, username, password_hash) VALUES (?, ?, ?)",
                [(1, "alice", "unused"), (2, "bob", "unused")],
            )
            db.executemany(
                """INSERT INTO links
                   (user_id, code, primary_url, state, behavior_rule, created_at)
                   VALUES (?, ?, ?, ?, ?, datetime('now'))""",
                [
                    (1, "alpha", "https://example.org/docs", "Active", "standard"),
                    (1, "bravo", "https://example.org/docs2", "Inactive", "standard"),
                    (1, "delta", "https://example.org/docs3", "Active", "progression"),
                    (1, "echo", "https://example.org/a_b!20%25", "Active", "standard"),
                    (2, "private99", "https://example.org/docs", "Active", "standard"),
                ],
            )
        with self.client.session_transaction() as session:
            session[config.USER_SESSION_KEY] = 1

    def dashboard(self, **params):
        captured = {}

        def capture(sender, template, context, **extra):
            if template.name == "index.html":
                captured.update(context)

        with template_rendered.connected_to(capture, self.app):
            response = self.client.get("/dashboard", query_string=params)
        self.assertEqual(response.status_code, 200)
        codes = [row["code"] for row in captured["links"]]
        self.assertNotIn("private99", codes)
        return codes, captured, response.get_data(as_text=True)

    def test_account_isolation(self):
        codes, _, html = self.dashboard()
        self.assertCountEqual(codes, ["alpha", "bravo", "delta", "echo"])
        self.assertNotIn("private99", html)
        self.assertEqual(self.dashboard(q="private99")[0], [])

    def test_search_code_and_url(self):
        self.assertEqual(self.dashboard(q="ALPH")[0], ["alpha"])
        self.assertEqual(self.dashboard(q="docs2")[0], ["bravo"])

    def test_filters_work_independently(self):
        self.assertEqual(self.dashboard(state="Inactive")[0], ["bravo"])
        self.assertEqual(self.dashboard(rule="progression")[0], ["delta"])
        self.assertEqual(self.dashboard(q="   docs3   ")[0], ["delta"])

    def test_paused_filter_keeps_bulk_actions_scoped_to_visible_links(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE links SET manually_paused = 1 WHERE code = 'alpha'")
        codes, _, html = self.dashboard(state="Paused")
        self.assertEqual(codes, ["alpha"])
        self.assertIn('id="bulkResumeBtn"', html)
        self.assertEqual(html.count('data-link-code='), 1)
        self.assertIn('data-link-code="alpha"', html)
        self.assertNotIn("alpha", self.dashboard(state="Active")[0])

    def test_empty_account(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM links WHERE user_id = 1")
        codes, context, html = self.dashboard()
        self.assertEqual(codes, [])
        self.assertEqual(context["link_count"], 0)
        self.assertIn("Your first smart link", html)

    def test_search_literal_characters(self):
        for term in ("%", "_", "!"):
            with self.subTest(term=term):
                self.assertEqual(self.dashboard(q=term)[0], ["echo"])

    def test_combined_filters_keep_account_totals(self):
        codes, context, html = self.dashboard(q="docs", state="Active", rule="standard")
        self.assertEqual(codes, ["alpha"])
        self.assertIn("alpha", html)
        self.assertNotIn("bravo", html)
        self.assertEqual(context["link_count"], 4)
        totals = {row["state"]: row["count"] for row in context["chart_data"]["linkStats"]}
        self.assertEqual(totals, {"Active": 3, "Inactive": 1})

    def test_empty_results_keep_filter_controls(self):
        codes, _, html = self.dashboard(q="no-match")
        self.assertEqual(codes, [])
        parsed = DashboardHTML()
        parsed.feed(html)
        self.assertTrue({"q", "state", "rule"}.issubset(parsed.controls))

    def test_invalid_page_uses_first_page(self):
        first = self.dashboard()[0]
        for value in ("abc", "0", "-1"):
            with self.subTest(page=value):
                self.assertEqual(self.dashboard(page=value)[0], first)

    def test_page_two_preserves_filters_and_has_distinct_results(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executemany(
                """INSERT INTO links (user_id, code, primary_url, created_at)
                   VALUES (1, ?, 'https://example.org/batch', '2025-01-01')""",
                [(f"batch{i:03d}",) for i in range(101)],
            )
        params = dict(q="batch", state="Active", rule="standard")
        first, context, html = self.dashboard(**params)
        self.assertEqual(context["link_count"], 105)
        self.assertEqual(first, [f"batch{i:03d}" for i in range(100, 90, -1)])
        parsed = DashboardHTML()
        parsed.feed(html)
        next_pages = [p for p in parsed.page_links if p["page"] == ["2"]]
        self.assertTrue(next_pages, "Missing dashboard link to page two")
        for name, value in params.items():
            self.assertEqual(next_pages[0].get(name), [value])
        second = self.dashboard(page=2, **params)[0]
        self.assertEqual(second, [f"batch{i:03d}" for i in range(90, 80, -1)])
        last, _, html = self.dashboard(page="999999999999999999999", **params)
        self.assertEqual(last, ["batch000"])
        parsed = DashboardHTML()
        parsed.feed(html)
        self.assertEqual(parsed.page_links, [
            {"page": ["10"], "q": ["batch"], "state": ["Active"], "rule": ["standard"]}
        ])

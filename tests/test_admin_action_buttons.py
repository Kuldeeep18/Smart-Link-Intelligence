"""Admin action buttons carry untrusted text in data attributes (#134)."""

import os
import sqlite3
import tempfile
import unittest
from html.parser import HTMLParser
from unittest.mock import patch

import admin_panel
import app as app_module
import config
import database

TRICKY = """O'Neil "quoted" back\\slash');alert(1);//"""


class TagCollector(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append(dict(attrs))

    def actions(self, action):
        return [attrs for attrs in self.tags if attrs.get("data-action") == action]


class AdminActionButtonTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db_path = os.path.join(tmp.name, "test.db")
        for module in (config, database, app_module, admin_panel):
            patcher = patch.object(module, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.app = app_module.create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess[config.ADMIN_SESSION_KEY] = True

        self.user_id = self._run(
            "INSERT INTO users (username, email, password_hash) VALUES (?, 'o@example.com', 'hash')", TRICKY
        )[0]
        self.ad_id = self._run(
            "INSERT INTO personalized_ads (user_id, title, description, cta_text, cta_url, grid_position, is_active) "
            "VALUES (?, ?, 'desc', 'Go', 'https://example.com', 1, 1)",
            self.user_id, TRICKY,
        )[0]

    def _run(self, query, *args):
        conn = sqlite3.connect(self.db_path)
        try:
            cursor = conn.execute(query, args)
            rows = cursor.fetchall()
            conn.commit()
            return cursor.lastrowid, rows
        finally:
            conn.close()

    def _page(self, path):
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, 200)
        page = TagCollector(resp.get_data(as_text=True))
        for attrs in page.tags:
            for name, value in attrs.items():
                if name.startswith("on"):
                    self.assertNotIn("Neil", value or "")
        return page

    def test_ads_page_uses_data_attributes(self):
        page = self._page("/admin/ads")
        (button,) = page.actions("delete-ad")
        self.assertEqual(button["data-ad-id"], str(self.ad_id))
        self.assertEqual(button["data-ad-title"], TRICKY)
        self.assertEqual(page.actions("toggle-ad")[0]["data-ad-id"], str(self.ad_id))

    def test_users_page_uses_data_attributes(self):
        (button,) = self._page("/admin/users").actions("delete-user")
        self.assertEqual(button["data-user-id"], str(self.user_id))
        self.assertEqual(button["data-username"], TRICKY)

    def test_user_detail_page_uses_data_attributes(self):
        page = self._page(f"/admin/users/{self.user_id}")
        (premium,) = page.actions("toggle-premium")
        self.assertEqual(premium["data-username"], TRICKY)
        self.assertEqual(premium["data-is-premium"], "false")
        self.assertEqual(page.actions("delete-user")[0]["data-username"], TRICKY)
        self.assertEqual(page.actions("delete-ad")[0]["data-ad-id"], str(self.ad_id))

    def test_empty_selection_clears_assignments(self):
        self._run("INSERT INTO ad_display_assignments (ad_id, target_user_id) VALUES (?, ?)", self.ad_id, self.user_id)
        path = f"/admin/ads/{self.ad_id}/display-to-users"
        page = self._page(path)
        form = next(attrs for attrs in page.tags if attrs.get("id") == "userSelectionForm")
        self.assertEqual(form["data-assigned-count"], "1")
        token = next(attrs["value"] for attrs in page.tags if attrs.get("name") == "csrf_token")

        resp = self.client.post(path, data={"csrf_token": token})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self._run("SELECT COUNT(*) FROM ad_display_assignments")[1], [(0,)])


if __name__ == "__main__":
    unittest.main()

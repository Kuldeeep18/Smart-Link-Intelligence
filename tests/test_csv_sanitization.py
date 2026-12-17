import unittest
from unittest.mock import patch

from flask import Flask

import admin_panel
from utils import sanitize_csv_cell


class SanitizeCsvCell(unittest.TestCase):
    def test_formula_triggers_are_prefixed(self):
        for value in ("=2+2", "+2+2", "-2+2", "@SUM(1,1)", "\t=2+2", "\r=2+2"):
            self.assertEqual(sanitize_csv_cell(value), "'" + value)

    def test_leading_whitespace_does_not_bypass(self):
        for value in ("  =2+2", "\t @SUM(1,1)", "\n=2+2"):
            self.assertEqual(sanitize_csv_cell(value), "'" + value)

    def test_plain_values_pass_through(self):
        for value in ("Dhaka", "user@example.com", "", "   ", "'=already"):
            self.assertEqual(sanitize_csv_cell(value), value)
        self.assertIsNone(sanitize_csv_cell(None))
        self.assertEqual(sanitize_csv_cell(42), 42)
        self.assertEqual(sanitize_csv_cell(-42), -42)
        self.assertEqual(sanitize_csv_cell(3.5), 3.5)

    def test_numeric_string_is_prefixed_per_spec(self):
        self.assertEqual(sanitize_csv_cell("-42"), "'-42")


class CsvExports(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)

    def export(self, view, rows):
        with self.app.app_context(), \
                patch.object(admin_panel, "query_db", return_value=rows), \
                patch.object(admin_panel, "log_admin_activity"):
            return view.__wrapped__().get_data(as_text=True)

    def test_export_users_neutralizes_username(self):
        body = self.export(admin_panel.export_users, [{
            "username": "=cmd", "email": "a@example.com",
            "membership_tier": None, "created_at": "2026-01-01 10:00",
            "link_count": 2, "total_clicks": 5, "total_revenue": 1.5,
        }])
        self.assertIn("'=cmd", body)
        self.assertIn("free", body)
        self.assertIn("$1.50", body)

    def test_export_revenue_neutralizes_title_and_keeps_system_ad(self):
        body = self.export(admin_panel.export_revenue, [{
            "title": '=HYPERLINK("x")', "username": "System",
            "is_active": 1, "impressions": 3, "total_revenue": 2.0,
        }])
        self.assertIn("'=HYPERLINK", body)
        self.assertIn("System", body)


if __name__ == "__main__":
    unittest.main()
"""The DDoS stats page must show a hashed IP and a truthful status for each event."""

import os
import re
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import app as app_module
import config
import database
import ddos_protection
from utils import hash_value
from datetime import datetime, timedelta, timezone

RAW_IP = "203.0.113.77"


class DDoSLinkStatsPageTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.test_db = os.path.join(self.tmpdir.name, "test_smart_links.db")
        self.orig_dbs = (config.DATABASE, database.DATABASE, app_module.DATABASE)
        config.DATABASE = database.DATABASE = app_module.DATABASE = self.test_db

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.test_db)
        cur = conn.cursor()
        elite_pro_expiry = (
            datetime.now(timezone.utc) + timedelta(days=30)
        ).isoformat()

        cur.execute(
            """
            INSERT INTO users (
                username,
                email,
                password_hash,
                membership_tier,
                premium_expires_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "elitepro",
                "elitepro@example.com",
                "hash",
                "elite_pro",
                elite_pro_expiry,
            ),
        )
        self.user_id = cur.lastrowid
        # A link that is still protected, and one that is not.
        self.protected = self._add_link(cur, "prot1", protection_level=4)
        self.calm = self._add_link(cur, "calm1", protection_level=0)
        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
            sess["username"] = "elitepro"

    def tearDown(self):
        config.DATABASE, database.DATABASE, app_module.DATABASE = self.orig_dbs
        try:
            self.tmpdir.cleanup()
        except PermissionError:
            pass

    def _add_link(self, cur, code, protection_level):
        cur.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at, protection_level) VALUES (?, ?, ?, ?, ?)",
            (self.user_id, code, "https://example.com/" + code, "2026-01-01T00:00:00", protection_level),
        )
        return cur.lastrowid

    def _add_event(self, link_id, event_type, detected_at, ip_address=None):
        conn = sqlite3.connect(self.test_db)
        conn.execute(
            "INSERT INTO ddos_events (link_id, event_type, severity, ip_address, detected_at, protection_level) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (link_id, event_type, 3, ip_address, detected_at, 3),
        )
        conn.commit()
        conn.close()

    def _stats_page(self, link_id):
        response = self.client.get(f"/ddos-protection/stats/{link_id}")
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    @staticmethod
    def _badge(html, icon, label):
        return re.search(r'<i class="bi %s me-1"></i>\s*%s' % (icon, label), html) is not None

    def test_ip_is_shown_as_a_short_hash_and_never_as_the_raw_address(self):
        self._add_event(self.protected, "rate_limited", "2026-01-02T10:00:00", RAW_IP)
        html = self._stats_page(self.protected)

        short_hash = hash_value(RAW_IP)[:8]
        self.assertIn(f'<code class="small">{short_hash}...</code>', html)
        self.assertNotIn(RAW_IP, html)
        self.assertNotIn(hash_value(RAW_IP), html)  # not even the full hash

    def test_the_same_address_always_gets_the_same_hash(self):
        self._add_event(self.protected, "rate_limited", "2026-01-02T10:00:00", RAW_IP)
        self._add_event(self.protected, "burst_detected", "2026-01-02T10:05:00", RAW_IP)
        html = self._stats_page(self.protected)
        self.assertEqual(html.count(f'<code class="small">{hash_value(RAW_IP)[:8]}...</code>'), 2)

    def test_event_without_an_address_shows_a_dash(self):
        self._add_event(self.protected, "link_disabled", "2026-01-02T10:00:00", None)
        html = self._stats_page(self.protected)
        self.assertNotIn('<code class="small">', html)
        self.assertIn('<span class="text-muted">-</span>', html)

    @staticmethod
    def _row(html, event_label):
        """The table row of the event with this label (the page has one row per event)."""
        rows = [row for row in re.findall(r"<tr>.*?</tr>", html, re.DOTALL) if event_label in row]
        assert len(rows) == 1, (event_label, len(rows))
        return rows[0]

    def test_status_follows_recoveries_and_the_link_state(self):
        # Before the recovery -> Resolved; the recovery itself -> Recovered;
        # after it, with the link protected again -> Active.
        self._add_event(self.protected, "captcha_required", "2026-01-02T09:00:00", RAW_IP)
        self._add_event(self.protected, "manual_recovery", "2026-01-02T10:00:00")
        self._add_event(self.protected, "temporary_disable", "2026-01-02T11:00:00", RAW_IP)
        html = self._stats_page(self.protected)

        before = self._row(html, "Captcha Required")
        recovery = self._row(html, "Manual Recovery")
        after = self._row(html, "Temporary Disable")
        self.assertRegex(before, r"bi-check-circle me-1\"></i>\s*Resolved")
        self.assertRegex(recovery, r"bi-check-circle me-1\"></i>\s*Recovered")
        self.assertRegex(after, r"bi-clock me-1\"></i>Active")

    def test_event_on_a_link_that_is_no_longer_protected_is_only_recorded(self):
        self._add_event(self.calm, "rate_limited", "2026-01-02T10:00:00", RAW_IP)
        html = self._stats_page(self.calm)

        self.assertTrue(self._badge(html, "bi-journal-text", "Recorded"))
        self.assertFalse(self._badge(html, "bi-clock", "Active"))

    def test_events_are_never_all_active(self):
        """Regression for the old template, which showed 'Active' for every row."""
        self._add_event(self.calm, "manual_recovery", "2026-01-02T10:00:00")
        html = self._stats_page(self.calm)
        self.assertNotIn("Active</span>", html.split("Security Event Timeline")[-1])

    def test_helper_hides_the_raw_address_and_marks_missing_ones(self):
        link = {"protection_level": 0, "auto_disabled": 0}
        with_ip = ddos_protection._event_for_display(
            {"event_type": "rate_limited", "detected_at": "2026-01-02T10:00:00", "ip_address": RAW_IP},
            link, None,
        )
        without_ip = ddos_protection._event_for_display(
            {"event_type": "rate_limited", "detected_at": "2026-01-02T10:00:00", "ip_address": None},
            link, None,
        )
        self.assertNotIn("ip_address", with_ip)
        self.assertEqual(with_ip["ip_hash_short"], hash_value(RAW_IP)[:8])
        self.assertIsNone(without_ip["ip_hash_short"])

    def test_auto_disabled_link_counts_as_still_protected(self):
        link = {"protection_level": 0, "auto_disabled": 1}
        view = ddos_protection._event_for_display(
            {"event_type": "link_disabled", "detected_at": "2026-01-02T10:00:00", "ip_address": None},
            link, None,
        )
        self.assertEqual(view["status"], "Active")

    def test_dashboard_shows_total_events_beyond_recent_events_limit(self):
        for i in range(25):
            self._add_event(
                self.protected,
                "rate_limited",
                f"2026-01-02T10:{i:02d}:00",
                RAW_IP,
            )

        response = self.client.get("/ddos-protection/")
        self.assertEqual(response.status_code, 200)

        html = response.get_data(as_text=True)
        self.assertIn("<h3 class=\"mb-0\">25</h3>", html)
        self.assertEqual(html.count("Rate Limited"), 20)

if __name__ == "__main__":
    unittest.main()

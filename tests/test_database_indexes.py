"""Checks that hot-path SQLite indexes are created idempotently and used by query plans."""

import hashlib
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1, dklen
    )

import admin_panel
import database


class DatabaseIndexesTests(unittest.TestCase):
    def test_indexes_created_idempotently_and_used_in_query_plans(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = f"{tmp}/test.db"
            with patch.object(database, "DATABASE", db_path), patch.object(
                admin_panel, "DATABASE", db_path
            ):
                database.ensure_db()
                database.ensure_db()
                admin_panel.ensure_admin_tables()
                admin_panel.ensure_admin_tables()

            conn = sqlite3.connect(db_path)
            try:
                indexes = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'index'"
                    ).fetchall()
                }
                expected = {
                    "idx_visits_link_id_ts",
                    "idx_visits_link_id_session_id",
                    "idx_links_user_id_created_at",
                    "idx_ddos_events_link_id_detected_at",
                    "idx_notification_dismissals_user_id_notification_id",
                    "idx_user_activity_user_id_timestamp",
                    "idx_user_activity_timestamp",
                    "idx_ad_impressions_user_id",
                    "idx_ad_impressions_timestamp",
                }
                self.assertTrue(expected.issubset(indexes))

                queries = [
                    "SELECT ts, ip_hash FROM visits WHERE link_id = ? ORDER BY ts DESC LIMIT 20",
                    "SELECT COUNT(*) FROM visits WHERE link_id = ? AND session_id = ?",
                    "SELECT id FROM links WHERE user_id = ? ORDER BY created_at DESC",
                    "SELECT id FROM ddos_events WHERE link_id = ? ORDER BY detected_at DESC",
                    "SELECT id FROM user_activity WHERE user_id = ? ORDER BY timestamp DESC",
                    "SELECT id FROM ad_impressions WHERE user_id = ?",
                ]
                for sql in queries:
                    plan = " ".join(
                        row[3]
                        for row in conn.execute(
                            f"EXPLAIN QUERY PLAN {sql}",
                            (1,) * sql.count("?"),
                        ).fetchall()
                    )
                    self.assertRegex(
                        plan,
                        r"USING (?:COVERING )?INDEX",
                        f"Expected index scan for {sql!r}, got {plan!r}",
                    )
            finally:
                conn.close()

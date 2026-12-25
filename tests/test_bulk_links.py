"""Regression tests for bulk link management and CSV export (#98)."""

import csv
import hashlib
import io
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import admin_panel
import app as app_module
import config
import database


class BulkLinksTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmpdir.cleanup)
        self.db_path = os.path.join(self.tmpdir.name, "bulk_links.db")
        for mod in (database, admin_panel, config, app_module):
            p = patch.object(mod, "DATABASE", self.db_path)
            p.start()
            self.addCleanup(p.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = self._conn()
        for name, tier in (("alice", "elite_pro"), ("bob", "elite_pro")):
            conn.execute(
                "INSERT INTO users (username, email, password_hash, membership_tier) VALUES (?, ?, ?, ?)",
                (name, f"{name}@example.com", "hash", tier),
            )
        self.alice = conn.execute("SELECT id FROM users WHERE username='alice'").fetchone()[0]
        self.bob = conn.execute("SELECT id FROM users WHERE username='bob'").fetchone()[0]
        conn.commit()
        conn.close()

    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _login(self, user_id, username):
        with self.client.session_transaction() as sess:
            sess["uid"] = user_id
            sess["username"] = username

    def _add_link(self, owner, code, primary_url="https://example.com", **cols):
        cols.setdefault("behavior_rule", "standard")
        cols.setdefault("state", "Active")
        keys = ", ".join(cols)
        marks = ", ".join("?" for _ in cols)
        conn = self._conn()
        link_id = conn.execute(
            f"INSERT INTO links (user_id, code, primary_url, created_at, {keys}) "
            f"VALUES (?, ?, ?, datetime('now'), {marks})",
            [owner, code, primary_url, *cols.values()],
        ).lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _seed_child_records(self, link_id, owner):
        conn = self._conn()
        conn.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, ts, ip_address) VALUES (?, ?, ?, datetime('now'), ?)",
            (link_id, f"sess-{link_id}", f"hash-{link_id}", "192.0.2.10"),
        )
        conn.execute(
            "INSERT INTO ddos_events (link_id, event_type, severity, ip_address, detected_at) "
            "VALUES (?, 'rate_limit', 2, '192.0.2.10', datetime('now'))",
            (link_id,),
        )
        ad_id = conn.execute(
            "INSERT INTO personalized_ads (user_id, title, description, cta_text, cta_url) "
            "VALUES (?, 'Ad', 'Desc', 'Go', 'https://example.com')",
            (owner,),
        ).lastrowid
        conn.execute(
            "INSERT INTO ad_impressions (ad_id, link_id, user_id, ad_type, ad_position, revenue) "
            "VALUES (?, ?, ?, 'custom', 1, 0.0)",
            (ad_id, link_id, owner),
        )
        conn.commit()
        conn.close()

    def _link(self, link_id):
        conn = self._conn()
        row = conn.execute("SELECT * FROM links WHERE id = ?", (link_id,)).fetchone()
        conn.close()
        return row

    # -- authentication & method/validation checks --------------------------
    def test_bulk_routes_require_authentication(self):
        self.assertEqual(self.client.post("/links/bulk-status", json={"link_ids": [1], "action": "pause"}).status_code, 302)
        self.assertEqual(self.client.post("/links/bulk-delete", json={"link_ids": [1]}).status_code, 302)
        self.assertEqual(self.client.get("/links/export-csv").status_code, 302)

    def test_bulk_post_routes_reject_disallowed_methods_and_invalid_payloads(self):
        link_id = self._add_link(self.alice, "method1")
        self._login(self.alice, "alice")
        # Non-POST mutation methods hit 405; GET falls through to /links/<code> (404) without mutating.
        self.assertEqual(self.client.put("/links/bulk-status").status_code, 405)
        self.assertEqual(self.client.put("/links/bulk-delete").status_code, 405)
        self.assertEqual(self.client.get("/links/bulk-status").status_code, 404)
        self.assertEqual(self.client.get("/links/bulk-delete").status_code, 404)
        self.assertEqual(self._link(link_id)["manually_paused"], 0)

        for payload in (
            None,
            {"action": "archive", "link_ids": [1]},
            {"action": "pause", "link_ids": []},
            {"action": "pause", "link_ids": [True]},
            {"action": "pause", "link_ids": [-1]},
            {"action": "pause", "link_ids": ["abc"]},
        ):
            if payload is None:
                resp = self.client.post("/links/bulk-status", data="not-json", content_type="text/plain")
            else:
                resp = self.client.post("/links/bulk-status", json=payload)
            self.assertEqual(resp.status_code, 400)

        for payload in ({}, {"link_ids": []}, {"link_ids": [False]}, {"link_ids": ["0"]}):
            self.assertEqual(self.client.post("/links/bulk-delete", json=payload).status_code, 400)

        self.assertEqual(self.client.get("/links/export-csv?ids=").status_code, 400)
        self.assertEqual(self.client.get("/links/export-csv?ids=abc").status_code, 400)

    def test_bulk_routes_enforce_csrf_when_enabled(self):
        link_id = self._add_link(self.alice, "csrf1")
        self.flask_app.config["CSRF_ENABLED"] = True
        self._login(self.alice, "alice")
        resp = self.client.post("/links/bulk-status", json={"link_ids": [link_id], "action": "pause"})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(self._link(link_id)["manually_paused"], 0)

    # -- bulk status & cross-user isolation ---------------------------------
    def test_bulk_pause_and_resume_owned_links_and_block_auto_disabled_resume(self):
        id1 = self._add_link(self.alice, "a1")
        id2 = self._add_link(self.alice, "a2")
        ddos_id = self._add_link(self.alice, "ddos1", state="Inactive", auto_disabled=1)
        self._login(self.alice, "alice")

        pause_resp = self.client.post(
            "/links/bulk-status",
            json={"link_ids": [id1, id2, ddos_id], "action": "pause"},
        )
        self.assertEqual(pause_resp.status_code, 200)
        pdata = pause_resp.get_json()
        self.assertTrue(pdata["success"])
        self.assertEqual(pdata["updated_count"], 3)
        self.assertEqual(self._link(id1)["state"], "Paused")
        self.assertEqual(self._link(id1)["manually_paused"], 1)
        self.assertEqual(self._link(id2)["state"], "Paused")
        self.assertEqual(self._link(ddos_id)["state"], "Inactive")
        self.assertEqual(self._link(ddos_id)["manually_paused"], 1)

        # Bulk resume restores non-auto-disabled links, keeps auto_disabled paused
        resume_resp = self.client.post(
            "/links/bulk-status",
            json={"link_ids": [id1, id2, ddos_id], "action": "resume"},
        )
        self.assertEqual(resume_resp.status_code, 200)
        rdata = resume_resp.get_json()
        self.assertEqual(set(rdata["updated_ids"]), {id1, id2})
        self.assertEqual(rdata["skipped_auto_disabled_ids"], [ddos_id])
        self.assertEqual(self._link(id1)["manually_paused"], 0)
        self.assertEqual(self._link(id1)["state"], "Active")
        self.assertEqual(self._link(ddos_id)["manually_paused"], 1)

        # Attempting to resume only an auto-disabled link fails with 409
        only_ddos = self.client.post(
            "/links/bulk-status",
            json={"link_ids": [ddos_id], "action": "resume"},
        )
        self.assertEqual(only_ddos.status_code, 409)

    def test_bulk_status_cannot_modify_other_users_links(self):
        alice_id = self._add_link(self.alice, "alice1")
        bob_id = self._add_link(self.bob, "bob1")
        self._login(self.bob, "bob")

        # Pure foreign ID list returns 404 and leaves Alice untouched
        resp = self.client.post(
            "/links/bulk-status",
            json={"link_ids": [alice_id], "action": "pause"},
        )
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(self._link(alice_id)["manually_paused"], 0)
        self.assertEqual(self._link(alice_id)["state"], "Active")

        # Mixed list updates only Bob's owned link and skips Alice's link
        mixed = self.client.post(
            "/links/bulk-status",
            json={"link_ids": [bob_id, alice_id], "action": "pause"},
        )
        self.assertEqual(mixed.status_code, 200)
        data = mixed.get_json()
        self.assertEqual(data["updated_ids"], [bob_id])
        self.assertEqual(data["skipped_ids"], [alice_id])
        self.assertEqual(self._link(bob_id)["manually_paused"], 1)
        self.assertEqual(self._link(alice_id)["manually_paused"], 0)

    # -- bulk delete cascade cleanup & cross-user isolation -----------------
    def test_bulk_delete_cascades_and_preserves_other_user_and_unselected_links(self):
        a1 = self._add_link(self.alice, "delA1")
        a2 = self._add_link(self.alice, "delA2")
        a_keep = self._add_link(self.alice, "keepA")
        b1 = self._add_link(self.bob, "keepBob")

        for lid, owner in ((a1, self.alice), (a2, self.alice), (a_keep, self.alice), (b1, self.bob)):
            self._seed_child_records(lid, owner)

        self._login(self.alice, "alice")
        # Including Bob's ID b1 in Alice's bulk delete must not delete b1
        resp = self.client.post("/links/bulk-delete", json={"link_ids": [a1, a2, b1]})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["deleted_count"], 2)
        self.assertEqual(set(data["deleted_ids"]), {a1, a2})
        self.assertEqual(data["skipped_ids"], [b1])

        conn = self._conn()
        for deleted_id in (a1, a2):
            self.assertIsNone(conn.execute("SELECT id FROM links WHERE id = ?", (deleted_id,)).fetchone())
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM visits WHERE link_id = ?", (deleted_id,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ddos_events WHERE link_id = ?", (deleted_id,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ad_impressions WHERE link_id = ?", (deleted_id,)).fetchone()[0], 0)

        for preserved_id in (a_keep, b1):
            self.assertIsNotNone(conn.execute("SELECT id FROM links WHERE id = ?", (preserved_id,)).fetchone())
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM visits WHERE link_id = ?", (preserved_id,)).fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ddos_events WHERE link_id = ?", (preserved_id,)).fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM ad_impressions WHERE link_id = ?", (preserved_id,)).fetchone()[0], 1)
        conn.close()

        # Bob trying to bulk-delete Alice's remaining link gets 404 and nothing is removed
        self._login(self.bob, "bob")
        forbidden = self.client.post("/links/bulk-delete", json={"link_ids": [a_keep]})
        self.assertEqual(forbidden.status_code, 404)
        self.assertIsNotNone(self._link(a_keep))

    # -- CSV export isolation & formula neutralization ----------------------
    def test_export_csv_owner_isolation_and_formula_neutralization(self):
        a1 = self._add_link(
            self.alice,
            "=CMD()",
            primary_url="https://alice.example/one",
            returning_url="+SUM(1,2)",
            cta_url="@HYPERLINK(\"https://evil.example\")",
        )
        a2 = self._add_link(
            self.alice,
            "\t-1+1",
            primary_url="https://alice.example/two",
            manually_paused=1,
            state="Paused",
        )
        b1 = self._add_link(self.bob, "bobsecret", primary_url="https://bob.example/secret")
        self._seed_child_records(a1, self.alice)

        self._login(self.alice, "alice")
        resp = self.client.get("/links/export-csv")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("text/csv", resp.content_type)
        rows = list(csv.reader(io.StringIO(resp.get_data(as_text=True))))
        self.assertEqual(rows[0], ["Code", "Primary URL", "Returning URL", "CTA URL", "Rule", "State", "Clicks", "Created At"])

        exported_codes = {row[0] for row in rows[1:]}
        self.assertIn("'=CMD()", exported_codes)
        self.assertIn("'\t-1+1", exported_codes)
        self.assertNotIn("bobsecret", exported_codes)

        by_code = {row[0]: row for row in rows[1:]}
        self.assertEqual(by_code["'=CMD()"][2], "'+SUM(1,2)")
        self.assertEqual(by_code["'=CMD()"][3], "'@HYPERLINK(\"https://evil.example\")")
        self.assertEqual(by_code["'=CMD()"][6], "1")
        self.assertEqual(by_code["'\t-1+1"][5], "Paused")

        # Filtering by selected IDs includes only Alice's selected links, never Bob's
        filtered = self.client.get(f"/links/export-csv?ids={a2},{b1}")
        self.assertEqual(filtered.status_code, 200)
        filtered_rows = list(csv.reader(io.StringIO(filtered.get_data(as_text=True))))
        self.assertEqual(len(filtered_rows), 2)
        self.assertEqual(filtered_rows[1][0], "'\t-1+1")

    # -- dashboard UI rendering ---------------------------------------------
    def test_dashboard_renders_bulk_selection_toolbar_and_script(self):
        link_id = self._add_link(self.alice, "dash1", primary_url="https://dash.example")
        self._login(self.alice, "alice")
        resp = self.client.get("/dashboard")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        for marker in (
            'id="bulkActionsToolbar"',
            'id="selectAllLinks"',
            f'id="selectLink_{link_id}"',
            'id="bulkPauseBtn"',
            'id="bulkResumeBtn"',
            'id="bulkExportCsvBtn"',
            'id="bulkDeleteBtn"',
            "/static/js/bulk_links.js",
        ):
            self.assertIn(marker, html)


if __name__ == "__main__":
    unittest.main()

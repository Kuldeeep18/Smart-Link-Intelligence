"""Regression tests for link pause/resume and extended Edit Link fields (#61)."""
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import admin_panel
import app as app_module
import config
import database
from routes.links import _clean_preview_text
from utils import utcnow
from werkzeug.security import generate_password_hash

LOC_MOCK = {"country": "US", "city": "Local", "latitude": 0.0, "longitude": 0.0, "timezone": "UTC"}
ISP_MOCK = {"isp": "Local", "hostname": "localhost", "org": "Local"}
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0"}
PASSWORD = "s3cret-pass"


class PauseAndEditLinkTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmpdir.cleanup)
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        for mod in (database, admin_panel, config, app_module):
            p = patch.object(mod, "DATABASE", self.db_path)
            p.start()
            self.addCleanup(p.stop)
        for target, value in (
            ("routes.links.detect_region", "Local"),
            ("routes.links.get_detailed_location", LOC_MOCK),
            ("routes.links.get_isp_info", ISP_MOCK),
        ):
            p = patch(target, return_value=value)
            p.start()
            self.addCleanup(p.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = self._conn()
        for name, tier in (("alice", "elite_pro"), ("bob", "free"), ("carol", "elite")):
            expiry = (
                (utcnow() + timedelta(days=30)).isoformat()
                if tier == "elite_pro"
                else None
            )
            conn.execute(
                """
                INSERT INTO users (
                    username, email, password_hash,
                    membership_tier, premium_expires_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, f"{name}@example.com", "hash", tier, expiry),
            )
        self.alice = conn.execute("SELECT id FROM users WHERE username='alice'").fetchone()[0]
        self.bob = conn.execute("SELECT id FROM users WHERE username='bob'").fetchone()[0]
        self.carol = conn.execute("SELECT id FROM users WHERE username='carol'").fetchone()[0]
        self.alice_rule = conn.execute(
            "INSERT INTO behavior_rules (user_id, rule_name) VALUES (?, 'alice rule')", (self.alice,)
        ).lastrowid
        self.bob_rule = conn.execute(
            "INSERT INTO behavior_rules (user_id, rule_name) VALUES (?, 'bob rule')", (self.bob,)
        ).lastrowid
        self.alice_profile = conn.execute(
            "INSERT INTO security_profiles (user_id, profile_name) VALUES (?, 'alice profile')", (self.alice,)
        ).lastrowid
        self.bob_profile = conn.execute(
            "INSERT INTO security_profiles (user_id, profile_name) VALUES (?, 'bob profile')", (self.bob,)
        ).lastrowid
        conn.commit()
        conn.close()

    # -- helpers -----------------------------------------------------------
    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _add_link(self, code, owner=None, **cols):
        cols.setdefault("primary_url", "https://example.com/primary")
        cols.setdefault("behavior_rule", "standard")
        cols.setdefault("state", "Active")
        keys = ", ".join(cols)
        marks = ", ".join("?" for _ in cols)
        conn = self._conn()
        link_id = conn.execute(
            f"INSERT INTO links (user_id, code, created_at, {keys}) VALUES (?, ?, datetime('now'), {marks})",
            [owner or self.alice, code, *cols.values()],
        ).lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _link(self, link_id):
        conn = self._conn()
        row = conn.execute("SELECT * FROM links WHERE id = ?", (link_id,)).fetchone()
        conn.close()
        return row

    def _visits(self, link_id):
        conn = self._conn()
        n = conn.execute("SELECT COUNT(*) FROM visits WHERE link_id = ?", (link_id,)).fetchone()[0]
        conn.close()
        return n

    def _login(self, user_id, username):
        with self.client.session_transaction() as sess:
            sess["uid"] = user_id
            sess["username"] = username

    def _toggle(self, link_id):
        return self.client.post(f"/toggle-link/{link_id}", headers={"X-Requested-With": "XMLHttpRequest"})

    def _update(self, link_id, **fields):
        payload = {"id": link_id, "primary_url": "https://example.com/primary"}
        payload.update(fields)
        return self.client.post("/update-link", json=payload)

    def test_clean_preview_text_removes_controls_and_preserves_text(self):
        cleaned, error = _clean_preview_text("  Café\u0000\u0007 line 1\nline 2\t  ", 1000, "Preview description")

        self.assertIsNone(error)
        self.assertEqual(cleaned, "Café line 1\nline 2")

    def test_clean_preview_text_preserves_exact_length_and_rejects_excess(self):
        self.assertEqual(_clean_preview_text("x" * 200, 200, "Preview title"), ("x" * 200, None))
        self.assertEqual(
            _clean_preview_text("x" * 1000, 1000, "Preview description"),
            ("x" * 1000, None),
        )
        self.assertEqual(
            _clean_preview_text("x" * 201, 200, "Preview title")[1],
            "Preview title must be at most 200 characters",
        )
        self.assertEqual(
            _clean_preview_text("x" * 1001, 1000, "Preview description")[1],
            "Preview description must be at most 1000 characters",
        )

    def test_clean_preview_text_rejects_non_string_and_preserves_none(self):
        self.assertEqual(_clean_preview_text(None, 200, "Preview title"), (None, None))
        self.assertEqual(
            _clean_preview_text(["title"], 200, "Preview title"),
            (None, "Preview title must be text"),
        )

    # -- toggle: ownership / auth -----------------------------------------
    def test_toggle_requires_login(self):
        link_id = self._add_link("auth1")
        try:
            resp = self._toggle(link_id)
            self.assertNotEqual(resp.status_code, 200)
        except Exception as exc:  # login_required builds a non-existent "login" endpoint
            self.assertIn("login", str(exc))
        self.assertEqual(self._link(link_id)["manually_paused"], 0)
        self.assertEqual(self._link(link_id)["state"], "Active")

    def test_toggle_rejects_non_owner_and_missing_link(self):
        link_id = self._add_link("own1")
        self._login(self.bob, "bob")
        resp = self._toggle(link_id)
        self.assertEqual(resp.status_code, 404)
        self.assertFalse(resp.get_json()["success"])
        self.assertEqual(self._link(link_id)["state"], "Active")
        self.assertEqual(self._toggle(999999).status_code, 404)

    def test_toggle_get_not_allowed(self):
        link_id = self._add_link("get1")
        self._login(self.alice, "alice")
        self.assertEqual(self.client.get(f"/toggle-link/{link_id}").status_code, 405)

    # -- toggle: pause / resume -------------------------------------------
    def test_owner_can_pause_and_resume(self):
        link_id = self._add_link("tog1")
        self._login(self.alice, "alice")

        resp = self._toggle(link_id)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertTrue(data["paused"])
        row = self._link(link_id)
        self.assertEqual(row["state"], "Paused")
        self.assertEqual(row["manually_paused"], 1)

        resp = self._toggle(link_id)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertFalse(data["paused"])
        row = self._link(link_id)
        self.assertEqual(row["state"], "Active")
        self.assertEqual(row["manually_paused"], 0)

    def test_resume_restores_activity_state(self):
        link_id = self._add_link("tog2", state="Decaying")
        self._login(self.alice, "alice")
        self._toggle(link_id)
        self.assertEqual(self._link(link_id)["state"], "Paused")
        self._toggle(link_id)
        # No visits -> evaluate_state returns Active
        self.assertEqual(self._link(link_id)["state"], "Active")

    def test_cannot_resume_auto_disabled_link(self):
        link_id = self._add_link("ddos1", state="Inactive", auto_disabled=1)
        self._login(self.alice, "alice")
        self._toggle(link_id)  # pause keeps Inactive so DDoS status stays visible
        row = self._link(link_id)
        self.assertEqual(row["manually_paused"], 1)
        self.assertEqual(row["state"], "Inactive")

        resp = self._toggle(link_id)
        self.assertEqual(resp.status_code, 409)
        self.assertFalse(resp.get_json()["success"])
        row = self._link(link_id)
        self.assertEqual(row["manually_paused"], 1)
        self.assertEqual(row["auto_disabled"], 1)

        # After DDoS recovery clears auto_disabled, the owner can resume.
        conn = self._conn()
        conn.execute("UPDATE links SET auto_disabled = 0 WHERE id = ?", (link_id,))
        conn.commit()
        conn.close()
        self.assertEqual(self._toggle(link_id).status_code, 200)
        self.assertEqual(self._link(link_id)["manually_paused"], 0)

    def test_ddos_recovery_does_not_clear_manual_pause(self):
        link_id = self._add_link("ddos2")
        self._login(self.alice, "alice")
        self._toggle(link_id)
        conn = self._conn()
        # Simulate recover_link(): resets protection and sets state Active.
        conn.execute(
            "UPDATE links SET protection_level = 0, auto_disabled = 0, ddos_detected_at = NULL, "
            "state = 'Active' WHERE id = ?", (link_id,))
        conn.commit()
        conn.close()
        resp = self.client.get("/r/ddos2?direct=true", headers=UA)
        self.assertEqual(resp.status_code, 403)
        self.assertIn(b"paused", resp.data.lower())

    # -- paused enforcement ------------------------------------------------
    def test_paused_link_blocks_redirect_without_logging_visit(self):
        link_id = self._add_link("blk1")
        self._login(self.alice, "alice")
        self._toggle(link_id)
        self.client.get("/logout")

        resp = self.client.get("/r/blk1?direct=true", headers=UA)
        self.assertEqual(resp.status_code, 403)
        self.assertIn(b"Link Paused", resp.data)
        self.assertNotIn("Location", resp.headers)
        self.assertEqual(self._visits(link_id), 0)

        # Legacy rows where only state says Paused are blocked too.
        legacy = self._add_link("blk2", state="Paused")
        self.assertEqual(self.client.get("/r/blk2?direct=true", headers=UA).status_code, 403)
        self.assertEqual(self._visits(legacy), 0)

    def test_paused_preview_bot_gets_notice_not_og_preview(self):
        self._add_link("bot1", manually_paused=1, state="Paused", preview_title="Secret title")
        resp = self.client.get("/r/bot1", headers={"User-Agent": "facebookexternalhit/1.1"})
        self.assertEqual(resp.status_code, 403)
        self.assertNotIn(b"Secret title", resp.data)

    def test_resumed_link_redirects_and_logs_visit(self):
        link_id = self._add_link("res1")
        self._login(self.alice, "alice")
        self._toggle(link_id)
        self._toggle(link_id)
        resp = self.client.get("/r/res1?direct=true", headers=UA)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp.headers["Location"], "https://example.com/primary")
        self.assertEqual(self._visits(link_id), 1)

    def test_paused_password_link_blocks_form_and_correct_password(self):
        pw_hash = generate_password_hash(PASSWORD)
        link_id = self._add_link("pw1", behavior_rule="password_protected", password_hash=pw_hash)
        self._login(self.alice, "alice")
        self._toggle(link_id)

        page = self.client.get("/p/pw1", headers=UA)
        self.assertEqual(page.status_code, 403)
        self.assertNotIn(b'name="password"', page.data)

        post = self.client.post("/p/pw1?direct=true", data={"password": PASSWORD}, headers=UA)
        self.assertEqual(post.status_code, 403)
        self.assertEqual(self._visits(link_id), 0)

        short = self.client.get("/r/pw1", headers=UA)
        self.assertEqual(short.status_code, 403)

    def test_paused_link_blocks_ads_interstitial(self):
        self._add_link("ads1", manually_paused=1, state="Paused")
        resp = self.client.get("/ads/ads1?target=https://example.com/primary", headers=UA)
        self.assertEqual(resp.status_code, 403)
        self.assertIn(b"Link Paused", resp.data)

    def test_active_links_unaffected(self):
        link_id = self._add_link("ok1")
        resp = self.client.get("/r/ok1?direct=true", headers=UA)
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self._visits(link_id), 1)

    # -- dashboard UI ------------------------------------------------------
    def test_overview_shows_pause_controls_and_paused_badge(self):
        self._add_link("ui1")
        self._add_link("ui2", manually_paused=1, state="Paused", preview_title='Quote "q"')
        self._login(self.alice, "alice")
        page = self.client.get("/analytics-overview")
        self.assertEqual(page.status_code, 200)
        html = page.get_data(as_text=True)
        self.assertIn("toggle-pause-btn", html)
        self.assertIn('title="Pause Link"', html)
        self.assertIn('title="Resume Link"', html)
        self.assertIn('id="editPreviewTitle"', html)
        self.assertIn('id="editExpiresAt"', html)
        self.assertIn('id="editSecurityProfileId"', html)  # alice is elite_pro
        self.assertIn('data-preview-title="Quote &#34;q&#34;"', html)

    def test_overview_hides_security_profile_for_non_elite_pro(self):
        self._add_link("ui3", owner=self.bob)
        self._login(self.bob, "bob")
        html = self.client.get("/analytics-overview").get_data(as_text=True)
        self.assertNotIn('id="editSecurityProfileId"', html)
        self.assertIn('id="editBehaviorRuleId"', html)

    def test_overview_paused_filter(self):
        self._add_link("flt1")
        self._add_link("flt2", manually_paused=1, state="Paused")
        self._login(self.alice, "alice")
        paused = self.client.get("/analytics-overview?state=Paused").get_data(as_text=True)
        self.assertIn("flt2", paused)
        self.assertNotIn(">flt1<", paused)
        active = self.client.get("/analytics-overview?state=Active").get_data(as_text=True)
        self.assertIn("flt1", active)
        self.assertNotIn(">flt2<", active)

    # -- extended edit fields ---------------------------------------------
    def test_update_preview_metadata(self):
        link_id = self._add_link("ed1")
        self._login(self.alice, "alice")
        resp = self._update(
            link_id,
            preview_title="  My Title  ",
            preview_description="My description",
            preview_image="https://cdn.example.com/img.png",
        )
        self.assertEqual(resp.status_code, 200, resp.get_json())
        row = self._link(link_id)
        self.assertEqual(row["preview_title"], "My Title")
        self.assertEqual(row["preview_description"], "My description")
        self.assertEqual(row["preview_image"], "https://cdn.example.com/img.png")

        # Blank values clear the metadata
        self._update(link_id, preview_title="", preview_description="", preview_image="")
        row = self._link(link_id)
        self.assertIsNone(row["preview_title"])
        self.assertIsNone(row["preview_description"])
        self.assertIsNone(row["preview_image"])

    def test_update_sanitizes_and_validates_preview_fields(self):
        link_id = self._add_link("edtext", preview_title="Original", preview_description="Original description")
        self._login(self.alice, "alice")

        response = self._update(
            link_id,
            preview_title=" Café\u0000 title ",
            preview_description="Line one\nLine two\u0007",
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        row = self._link(link_id)
        self.assertEqual(row["preview_title"], "Café title")
        self.assertEqual(row["preview_description"], "Line one\nLine two")

        for field, value in (
            ("preview_title", "x" * 201),
            ("preview_description", "x" * 1001),
        ):
            response = self._update(link_id, **{field: value})
            self.assertEqual(response.status_code, 400, response.get_json())
        row = self._link(link_id)
        self.assertEqual(row["preview_title"], "Café title")
        self.assertEqual(row["preview_description"], "Line one\nLine two")

    def test_edit_preview_fields_have_matching_maxlength_attributes(self):
        link_id = self._add_link("edmaxlength")
        self._login(self.alice, "alice")

        html = self.client.get("/analytics-overview").get_data(as_text=True)

        self.assertIn('id="editPreviewTitle" maxlength="200"', html)
        self.assertRegex(html, r'id="editPreviewDescription" rows="2" maxlength="1000"')

        create_html = self.client.get("/dashboard").get_data(as_text=True)
        self.assertRegex(create_html, r'name="preview_title"[^>]*maxlength="200"')
        self.assertRegex(create_html, r'name="preview_description"[^>]*maxlength="1000"')

    def test_update_without_new_fields_keeps_existing_metadata(self):
        link_id = self._add_link("ed2", preview_title="Keep", expires_at="2030-01-01T00:00:00")
        self._login(self.alice, "alice")
        self.assertEqual(self._update(link_id).status_code, 200)
        row = self._link(link_id)
        self.assertEqual(row["preview_title"], "Keep")
        self.assertEqual(row["expires_at"], "2030-01-01T00:00:00")

    def test_update_rejects_unsafe_preview_image_and_long_text(self):
        link_id = self._add_link("ed3", preview_image="https://ok.example/a.png")
        self._login(self.alice, "alice")
        for bad in ("javascript:alert(1)", "data:text/html,hi", "ftp://example.com/a.png", "http://"):
            resp = self._update(link_id, preview_image=bad)
            self.assertEqual(resp.status_code, 400, bad)
        self.assertEqual(self._update(link_id, preview_image={"x": 1}).status_code, 400)
        self.assertEqual(self._update(link_id, preview_title="x" * 201).status_code, 400)
        self.assertEqual(self._update(link_id, preview_description=["a"]).status_code, 400)
        self.assertEqual(self._link(link_id)["preview_image"], "https://ok.example/a.png")

        # Stored upload filenames from link creation remain valid.
        self.assertEqual(self._update(link_id, preview_image="preview_ed3_123.png").status_code, 200)

    def test_update_behavior_rule_requires_ownership(self):
        link_id = self._add_link("ed4")
        self._login(self.alice, "alice")
        self.assertEqual(self._update(link_id, behavior_rule_id=self.alice_rule).status_code, 200)
        self.assertEqual(self._link(link_id)["behavior_rule_id"], self.alice_rule)

        for bad in (self.bob_rule, 424242):
            self.assertEqual(self._update(link_id, behavior_rule_id=bad).status_code, 400)
        for bad in ("abc", True, -1, 1.5, [1]):
            self.assertEqual(self._update(link_id, behavior_rule_id=bad).status_code, 400, bad)
        self.assertEqual(self._link(link_id)["behavior_rule_id"], self.alice_rule)

        self.assertEqual(self._update(link_id, behavior_rule_id="").status_code, 200)
        self.assertIsNone(self._link(link_id)["behavior_rule_id"])
        self._update(link_id, behavior_rule_id=str(self.alice_rule))
        self.assertEqual(self._link(link_id)["behavior_rule_id"], self.alice_rule)
        self._update(link_id, behavior_rule_id=None)
        self.assertIsNone(self._link(link_id)["behavior_rule_id"])

    def test_update_security_profile_elite_pro_and_ownership(self):
        link_id = self._add_link("ed5")
        self._login(self.alice, "alice")
        self.assertEqual(self._update(link_id, security_profile_id=self.alice_profile).status_code, 200)
        self.assertEqual(self._link(link_id)["security_profile_id"], self.alice_profile)
        self.assertEqual(self._update(link_id, security_profile_id=self.bob_profile).status_code, 400)
        self.assertEqual(self._link(link_id)["security_profile_id"], self.alice_profile)
        self.assertEqual(self._update(link_id, security_profile_id="").status_code, 200)
        self.assertIsNone(self._link(link_id)["security_profile_id"])

    def test_update_security_profile_rejected_for_non_elite_pro(self):
        for user, name in ((self.bob, "bob"), (self.carol, "carol")):
            link_id = self._add_link(f"ed6{name}", owner=user)
            self._login(user, name)
            resp = self._update(link_id, security_profile_id=self.bob_profile)
            self.assertEqual(resp.status_code, 403, name)
            self.assertIsNone(self._link(link_id)["security_profile_id"])
            # Clearing is harmless and allowed.
            self.assertEqual(self._update(link_id, security_profile_id="").status_code, 200)

    def test_update_expires_at_parsing(self):
        link_id = self._add_link("ed7")
        self._login(self.alice, "alice")
        cases = {
            "2030-05-01T10:30": "2030-05-01T10:30:00",
            "2030-05-01 10:30:15": "2030-05-01T10:30:15",
            "2030-05-01T12:30:00+02:00": "2030-05-01T10:30:00",
            "2030-05-01T10:30:00Z": "2030-05-01T10:30:00",
            "2030-05-01": "2030-05-01T00:00:00",
        }
        for raw, expected in cases.items():
            resp = self._update(link_id, expires_at=raw)
            self.assertEqual(resp.status_code, 200, (raw, resp.get_json()))
            self.assertEqual(self._link(link_id)["expires_at"], expected, raw)

        for bad in ("tomorrow", "2030-13-01T00:00", "x" * 41, 12345, ["2030"]):
            self.assertEqual(self._update(link_id, expires_at=bad).status_code, 400, bad)
        self.assertEqual(self._link(link_id)["expires_at"], "2030-05-01T00:00:00")

        self.assertEqual(self._update(link_id, expires_at="").status_code, 200)
        self.assertIsNone(self._link(link_id)["expires_at"])

    def test_updated_expiry_is_enforced_on_redirect(self):
        link_id = self._add_link("ed8")
        self._login(self.alice, "alice")
        past = (utcnow() - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M")
        self.assertEqual(self._update(link_id, expires_at=past).status_code, 200)
        resp = self.client.get("/r/ed8?direct=true", headers=UA)
        self.assertEqual(resp.status_code, 410)
        self.assertIn(b"expired", resp.data)

    def test_update_extended_fields_still_checks_ownership(self):
        link_id = self._add_link("ed9", preview_title="Alice")
        self._login(self.bob, "bob")
        resp = self._update(link_id, preview_title="Bob")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(self._link(link_id)["preview_title"], "Alice")

    def test_invalid_extended_field_does_not_partially_update(self):
        link_id = self._add_link("ed10", preview_title="Before")
        self._login(self.alice, "alice")
        resp = self.client.post("/update-link", json={
            "id": link_id, "primary_url": "https://changed.example/",
            "preview_title": "After", "expires_at": "not a date",
        })
        self.assertEqual(resp.status_code, 400)
        row = self._link(link_id)
        self.assertEqual(row["preview_title"], "Before")
        self.assertEqual(row["primary_url"], "https://example.com/primary")


if __name__ == "__main__":
    unittest.main()

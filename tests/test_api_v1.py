import hashlib
import os
import re
import sqlite3
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

from werkzeug.security import generate_password_hash

import admin_panel
import app as app_module
import config
import database
from rate_limiter import ApiKeyRateLimiter
from utils import utcnow


class ApiV1Tests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.orig_dbs = (config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE)
        config.DATABASE = self.db_path
        database.DATABASE = self.db_path
        app_module.DATABASE = self.db_path
        admin_panel.DATABASE = self.db_path

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.flask_app.config["CSRF_ENABLED"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier) VALUES (?, ?, ?, ?)",
            ("alice", "alice@example.com", generate_password_hash("StrongPass!123"), "free"),
        )
        conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier) VALUES (?, ?, ?, ?)",
            ("bob", "bob@example.com", generate_password_hash("StrongPass!123"), "free"),
        )
        self.alice_id = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        self.bob_id = conn.execute("SELECT id FROM users WHERE username = 'bob'").fetchone()[0]
        conn.commit()
        conn.close()

    def tearDown(self):
        config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE = self.orig_dbs
        self.tmpdir.cleanup()

    def _login_as(self, client, user_id):
        with client.session_transaction() as sess:
            sess[config.USER_SESSION_KEY] = user_id
            sess["_csrf_token"] = "test-csrf-token"
        return "test-csrf-token"

    def _create_key_via_settings(self, client, user_id, name="Test Key"):
        csrf = self._login_as(client, user_id)
        resp = client.post(
            "/settings/api-keys",
            data={"name": name, "csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        html = resp.data.decode("utf-8")
        match = re.search(r'id="newApiKeyToken"\s+value="([^"]+)"', html)
        self.assertIsNotNone(match, "Expected raw API token to be shown once on creation")
        return match.group(1), csrf

    def test_key_lifecycle_hashed_storage_and_csrf_protection(self):
        # Missing CSRF token on /settings/api-keys must fail with 403
        self._login_as(self.client, self.alice_id)
        bad = self.client.post("/settings/api-keys", data={"name": "NoCSRF"})
        self.assertEqual(bad.status_code, 403)

        # Valid creation reveals token once and stores only SHA-256 hash
        raw_token, csrf = self._create_key_via_settings(self.client, self.alice_id, "CI Key")
        self.assertTrue(raw_token.startswith("sli_"))

        # Subsequent GET /settings must not expose raw token again
        second_view = self.client.get("/settings").data.decode("utf-8")
        self.assertNotIn(raw_token, second_view)

        conn = sqlite3.connect(self.db_path)
        row = conn.execute(
            "SELECT id, key_prefix, key_hash, revoked_at FROM api_keys WHERE user_id = ?",
            (self.alice_id,),
        ).fetchone()
        conn.close()
        self.assertIsNotNone(row)
        key_id, key_prefix, key_hash, revoked_at = row
        self.assertEqual(key_prefix, raw_token[:12])
        self.assertEqual(key_hash, hashlib.sha256(raw_token.encode("utf-8")).hexdigest())
        self.assertNotEqual(key_hash, raw_token)
        self.assertIsNone(revoked_at)

        # List API keys returns metadata without hash
        list_resp = self.client.get("/settings/api-keys")
        self.assertEqual(list_resp.status_code, 200)
        keys = list_resp.get_json()["api_keys"]
        self.assertEqual(len(keys), 1)
        self.assertNotIn("key_hash", keys[0])

        # Revoking key marks revoked_at and blocks subsequent API calls
        revoke_resp = self.client.post(
            f"/settings/api-keys/{key_id}/revoke",
            data={"csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertEqual(revoke_resp.status_code, 200)
        api_resp = self.client.get(
            "/api/v1/links",
            headers={"Authorization": f"Bearer {raw_token}"},
        )
        self.assertEqual(api_resp.status_code, 401)
        self.assertEqual(api_resp.mimetype, "application/problem+json")
        self.assertIn("revoked", api_resp.get_json()["detail"].lower())

    def test_bearer_auth_and_csrf_isolation(self):
        # Missing/invalid Bearer token -> 401
        self.assertEqual(self.client.get("/api/v1/links").status_code, 401)
        self.assertEqual(
            self.client.get("/api/v1/links", headers={"Authorization": "Bearer bad_token"}).status_code,
            401,
        )

        # Cookie-authenticated POST to /api/v1/links without Bearer token is still blocked by CSRF
        self._login_as(self.client, self.alice_id)
        csrf_blocked = self.client.post("/api/v1/links", json={"primary_url": "https://example.com"})
        self.assertEqual(csrf_blocked.status_code, 403)

    def test_crud_validation_pagination_stats_and_ownership_isolation(self):
        alice_client = self.flask_app.test_client()
        bob_client = self.flask_app.test_client()
        alice_token, _ = self._create_key_via_settings(alice_client, self.alice_id, "Alice Key")
        bob_token, _ = self._create_key_via_settings(bob_client, self.bob_id, "Bob Key")
        alice_headers = {"Authorization": f"Bearer {alice_token}"}
        bob_headers = {"Authorization": f"Bearer {bob_token}"}

        # Invalid URLs and max_clicks -> 400
        bad_url = alice_client.post(
            "/api/v1/links",
            json={"primary_url": "javascript:alert(1)"},
            headers=alice_headers,
        )
        self.assertEqual(bad_url.status_code, 400)

        bad_clicks = alice_client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com", "max_clicks": 0},
            headers=alice_headers,
        )
        self.assertEqual(bad_clicks.status_code, 400)

        # Create 3 links for Alice
        codes = []
        for idx in range(3):
            res = alice_client.post(
                "/api/v1/links",
                json={
                    "primary_url": f"https://example.com/{idx}",
                    "code": f"alice_code_{idx}",
                    "max_clicks": 50,
                },
                headers=alice_headers,
            )
            self.assertEqual(res.status_code, 201)
            codes.append(res.get_json()["link"]["code"])

        # last_used_at should now be populated
        conn = sqlite3.connect(self.db_path)
        last_used = conn.execute(
            "SELECT last_used_at FROM api_keys WHERE user_id = ?", (self.alice_id,)
        ).fetchone()[0]
        self.assertIsNotNone(last_used)

        # Seed a visit for stats
        link_id = conn.execute("SELECT id FROM links WHERE code = ?", (codes[0],)).fetchone()[0]
        conn.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, ts, country, device, is_suspicious) "
            "VALUES (?, 's1', 'h1', '2026-12-24T00:00:00Z', 'India', 'Desktop', 0)",
            (link_id,),
        )
        conn.commit()
        conn.close()

        # Pagination check
        page1 = alice_client.get("/api/v1/links?page=1&per_page=2", headers=alice_headers)
        self.assertEqual(page1.status_code, 200)
        p1_data = page1.get_json()
        self.assertEqual(len(p1_data["links"]), 2)
        self.assertEqual(p1_data["pagination"]["total"], 3)
        self.assertEqual(p1_data["pagination"]["total_pages"], 2)

        # Ownership isolation: Bob cannot read, patch, delete, or view stats of Alice's link
        self.assertEqual(bob_client.get(f"/api/v1/links/{codes[0]}", headers=bob_headers).status_code, 403)
        self.assertEqual(
            bob_client.patch(
                f"/api/v1/links/{codes[0]}",
                json={"state": "Paused"},
                headers=bob_headers,
            ).status_code,
            403,
        )
        self.assertEqual(bob_client.delete(f"/api/v1/links/{codes[0]}", headers=bob_headers).status_code, 403)
        self.assertEqual(bob_client.get(f"/api/v1/links/{codes[0]}/stats", headers=bob_headers).status_code, 403)

        # Nonexistent link -> 404
        self.assertEqual(alice_client.get("/api/v1/links/does_not_exist", headers=alice_headers).status_code, 404)

        # Stats check
        stats_resp = alice_client.get(f"/api/v1/links/{codes[0]}/stats", headers=alice_headers)
        self.assertEqual(stats_resp.status_code, 200)
        self.assertEqual(stats_resp.get_json()["total_clicks"], 1)
        self.assertEqual(stats_resp.get_json()["unique_visitors"], 1)

        # Patch & Delete
        patch_resp = alice_client.patch(
            f"/api/v1/links/{codes[0]}",
            json={"state": "Paused", "max_clicks": 10},
            headers=alice_headers,
        )
        self.assertEqual(patch_resp.status_code, 200)
        self.assertEqual(patch_resp.get_json()["link"]["state"], "Paused")
        self.assertEqual(patch_resp.get_json()["link"]["max_clicks"], 10)

        del_resp = alice_client.delete(f"/api/v1/links/{codes[0]}", headers=alice_headers)
        self.assertEqual(del_resp.status_code, 200)
        self.assertEqual(alice_client.get(f"/api/v1/links/{codes[0]}", headers=alice_headers).status_code, 404)

    def test_tier_limit_enforced_and_account_delete_cleans_up_keys(self):
        alice_token, csrf = self._create_key_via_settings(self.client, self.alice_id, "Tier Key")
        headers = {"Authorization": f"Bearer {alice_token}"}
        max_links = config.MEMBERSHIP_TIERS["free"]["max_links"]

        for i in range(max_links):
            resp = self.client.post(
                "/api/v1/links",
                json={"primary_url": f"https://example.com/tier-{i}"},
                headers=headers,
            )
            self.assertEqual(resp.status_code, 201)

        over_limit = self.client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com/overflow"},
            headers=headers,
        )
        self.assertEqual(over_limit.status_code, 403)
        self.assertEqual(over_limit.mimetype, "application/problem+json")
        self.assertIn("limit", over_limit.get_json()["detail"].lower())

        # Account deletion removes api_keys rows
        del_acct = self.client.post(
            "/settings/delete-account",
            data={
                "confirm_username": "alice",
                "confirm_password": "StrongPass!123",
                "csrf_token": csrf,
            },
        )
        self.assertEqual(del_acct.status_code, 302)
        conn = sqlite3.connect(self.db_path)
        remaining = conn.execute("SELECT COUNT(*) FROM api_keys WHERE user_id = ?", (self.alice_id,)).fetchone()[0]
        conn.close()
        self.assertEqual(remaining, 0)

    def test_security_audit_regressions(self):
        token, _ = self._create_key_via_settings(self.client, self.alice_id, "Key 1")
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Pagination overflow returns 400 RFC 7807 JSON instead of 500
        overflow = self.client.get("/api/v1/links?page=1000000000000000000", headers=headers)
        self.assertEqual(overflow.status_code, 400)
        self.assertEqual(overflow.mimetype, "application/problem+json")
        self.assertIn("pagination", overflow.get_json()["detail"].lower())

        # 2. Unknown /api/v1/ route returns RFC 7807 JSON 404
        not_found = self.client.get("/api/v1/unknown-endpoint", headers=headers)
        self.assertEqual(not_found.status_code, 404)
        self.assertEqual(not_found.mimetype, "application/problem+json")
        nf_body = not_found.get_json()
        self.assertEqual(nf_body["status"], 404)
        self.assertEqual(nf_body["title"], "Not Found")
        self.assertIn("detail", nf_body)
        self.assertIn("type", nf_body)

        # 3. Stateless /api/v1/ request does not emit Set-Cookie
        anon_client = self.flask_app.test_client()
        stateless_resp = anon_client.get("/api/v1/links", headers=headers)
        self.assertEqual(stateless_resp.status_code, 200)
        self.assertNotIn("Set-Cookie", stateless_resp.headers)

        # 4. Create link, verify PATCH syncs manually_paused and blocks auto_disabled resume
        created = anon_client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com/sync", "code": "sync_test"},
            headers=headers,
        )
        self.assertEqual(created.status_code, 201)
        link_id = created.get_json()["link"]["id"]

        anon_client.patch("/api/v1/links/sync_test", json={"state": "Paused"}, headers=headers)
        conn = sqlite3.connect(self.db_path)
        self.assertEqual(
            conn.execute("SELECT manually_paused FROM links WHERE id = ?", (link_id,)).fetchone()[0],
            1,
        )
        anon_client.patch("/api/v1/links/sync_test", json={"state": "Active"}, headers=headers)
        self.assertEqual(
            conn.execute("SELECT manually_paused FROM links WHERE id = ?", (link_id,)).fetchone()[0],
            0,
        )
        conn.execute("UPDATE links SET auto_disabled = 1 WHERE id = ?", (link_id,))
        conn.execute(
            "INSERT INTO ddos_events (link_id, event_type, severity, detected_at) VALUES (?, 'rate_limit', 2, '2026-12-24T00:00:00Z')",
            (link_id,),
        )
        conn.commit()
        conn.close()

        blocked_resume = anon_client.patch(
            "/api/v1/links/sync_test", json={"state": "Active"}, headers=headers
        )
        self.assertEqual(blocked_resume.status_code, 409)

        # 5. DELETE cleans up ddos_events
        self.assertEqual(anon_client.delete("/api/v1/links/sync_test", headers=headers).status_code, 200)
        conn = sqlite3.connect(self.db_path)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM ddos_events WHERE link_id = ?", (link_id,)).fetchone()[0],
            0,
        )

        # 6. Maintenance mode returns JSON 503 for /api/v1/*
        conn.execute(
            "INSERT OR REPLACE INTO system_settings (setting_key, setting_value) VALUES ('maintenance_mode', '1')"
        )
        conn.commit()
        conn.close()
        maint_resp = anon_client.get("/api/v1/links", headers=headers)
        self.assertEqual(maint_resp.status_code, 503)
        self.assertEqual(maint_resp.mimetype, "application/problem+json")
        self.assertIn("maintenance", maint_resp.get_json()["detail"].lower())

        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE system_settings SET setting_value = '0' WHERE setting_key = 'maintenance_mode'")
        conn.commit()
        conn.close()

        # 7. Active API key cap (max 5)
        for i in range(2, 6):
            self._create_key_via_settings(self.client, self.alice_id, f"Key {i}")
        csrf = self._login_as(self.client, self.alice_id)
        sixth_resp = self.client.post(
            "/settings/api-keys",
            data={"name": "Key 6", "csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertEqual(sixth_resp.status_code, 200)
        self.assertIn("maximum of 5 active api keys", sixth_resp.data.decode("utf-8").lower())
        conn = sqlite3.connect(self.db_path)
        key_count = conn.execute(
            "SELECT COUNT(*) FROM api_keys WHERE user_id = ? AND revoked_at IS NULL",
            (self.alice_id,),
        ).fetchone()[0]
        conn.close()
        self.assertEqual(key_count, 5)

    def _set_user_tier(self, user_id, tier, days_valid=30):
        expires_at = (
            (utcnow() + timedelta(days=days_valid)).isoformat()
            if days_valid is not None
            else None
        )
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "UPDATE users SET membership_tier = ?, premium_expires_at = ? WHERE id = ?",
            (tier, expires_at, user_id),
        )
        conn.commit()
        conn.close()

    def test_behavior_rules_password_preview_expiry_and_tier_gating(self):
        alice_client = self.flask_app.test_client()
        bob_client = self.flask_app.test_client()
        alice_token, _ = self._create_key_via_settings(alice_client, self.alice_id, "Alice Tier")
        bob_token, _ = self._create_key_via_settings(bob_client, self.bob_id, "Bob Tier")
        alice_headers = {"Authorization": f"Bearer {alice_token}"}
        bob_headers = {"Authorization": f"Bearer {bob_token}"}

        # Seed owned rules and security profiles
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO behavior_rules (user_id, rule_name, is_default) VALUES (?, ?, ?)",
            (self.alice_id, "Alice Rule", 1),
        )
        alice_rule_id = conn.execute(
            "SELECT id FROM behavior_rules WHERE rule_name = 'Alice Rule'"
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO behavior_rules (user_id, rule_name, is_default) VALUES (?, ?, ?)",
            (self.bob_id, "Bob Rule", 1),
        )
        bob_rule_id = conn.execute(
            "SELECT id FROM behavior_rules WHERE rule_name = 'Bob Rule'"
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO security_profiles (user_id, profile_name, is_default) VALUES (?, ?, ?)",
            (self.alice_id, "Alice Strict", 1),
        )
        alice_profile_id = conn.execute(
            "SELECT id FROM security_profiles WHERE profile_name = 'Alice Strict'"
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO security_profiles (user_id, profile_name, is_default) VALUES (?, ?, ?)",
            (self.bob_id, "Bob Strict", 1),
        )
        bob_profile_id = conn.execute(
            "SELECT id FROM security_profiles WHERE profile_name = 'Bob Strict'"
        ).fetchone()[0]
        conn.commit()
        conn.close()

        # Free user blocked from progression, password_protected, security_profile_id, and clearing/extending expiry
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={"primary_url": "https://example.com", "behavior_rule": "progression"},
                headers=alice_headers,
            ).status_code,
            403,
        )
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={
                    "primary_url": "https://example.com",
                    "behavior_rule": "password_protected",
                    "password": "pw",
                },
                headers=alice_headers,
            ).status_code,
            403,
        )
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={
                    "primary_url": "https://example.com",
                    "security_profile_id": alice_profile_id,
                },
                headers=alice_headers,
            ).status_code,
            403,
        )
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={"primary_url": "https://example.com", "expires_at": None},
                headers=alice_headers,
            ).status_code,
            403,
        )
        far_future = (utcnow() + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={"primary_url": "https://example.com", "expires_at": far_future},
                headers=alice_headers,
            ).status_code,
            403,
        )
        # Reserved code "bulk" rejected
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={"primary_url": "https://example.com", "code": "bulk"},
                headers=alice_headers,
            ).status_code,
            400,
        )
        # Free user can set expires_at within 7 days (Z suffix tested for Python 3.10 compat)
        within_week = (utcnow() + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        free_exp = alice_client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com/soon", "expires_at": within_week},
            headers=alice_headers,
        )
        self.assertEqual(free_exp.status_code, 201)
        self.assertIsNotNone(free_exp.get_json()["link"]["expires_at"])

        # Expired Elite Pro account falls back to free tier
        self._set_user_tier(self.alice_id, "elite_pro", days_valid=-2)
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={"primary_url": "https://example.com", "behavior_rule": "progression"},
                headers=alice_headers,
            ).status_code,
            403,
        )

        # Active Elite cannot assign security_profile_id
        self._set_user_tier(self.alice_id, "elite", days_valid=30)
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={
                    "primary_url": "https://example.com",
                    "security_profile_id": alice_profile_id,
                },
                headers=alice_headers,
            ).status_code,
            403,
        )

        # Upgrade Alice to active Elite Pro
        self._set_user_tier(self.alice_id, "elite_pro", days_valid=30)

        # Cannot create password_protected without password, or pass password on standard
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={"primary_url": "https://example.com", "behavior_rule": "password_protected"},
                headers=alice_headers,
            ).status_code,
            400,
        )
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={
                    "primary_url": "https://example.com",
                    "behavior_rule": "standard",
                    "password": "oops",
                },
                headers=alice_headers,
            ).status_code,
            400,
        )
        # Ownership checks on behavior_rule_id and security_profile_id
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={"primary_url": "https://example.com", "behavior_rule_id": bob_rule_id},
                headers=alice_headers,
            ).status_code,
            400,
        )
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={"primary_url": "https://example.com", "security_profile_id": bob_profile_id},
                headers=alice_headers,
            ).status_code,
            400,
        )
        # Invalid preview_image rejected
        self.assertEqual(
            alice_client.post(
                "/api/v1/links",
                json={
                    "primary_url": "https://example.com",
                    "preview_image": "javascript:alert(1)",
                },
                headers=alice_headers,
            ).status_code,
            400,
        )

        # Valid full-featured progression link
        prog = alice_client.post(
            "/api/v1/links",
            json={
                "primary_url": "https://example.com/p1",
                "returning_url": "https://example.com/p2",
                "cta_url": "https://example.com/cta",
                "code": "prog_link",
                "behavior_rule": "progression",
                "behavior_rule_id": alice_rule_id,
                "security_profile_id": alice_profile_id,
                "expires_at": "2027-06-01T12:00:00Z",
                "preview_title": "Launch Offer",
                "preview_description": "Exclusive campaign preview",
                "preview_image": "https://example.com/og.png",
            },
            headers=alice_headers,
        )
        self.assertEqual(prog.status_code, 201)
        p_link = prog.get_json()["link"]
        self.assertEqual(p_link["behavior_rule"], "progression")
        self.assertEqual(p_link["behavior_rule_id"], alice_rule_id)
        self.assertEqual(p_link["security_profile_id"], alice_profile_id)
        self.assertEqual(p_link["preview_title"], "Launch Offer")
        self.assertEqual(p_link["preview_description"], "Exclusive campaign preview")
        self.assertEqual(p_link["preview_image"], "https://example.com/og.png")
        self.assertFalse(p_link["password_protected"])
        self.assertNotIn("password_hash", p_link)

        # Switch to password_protected without password -> 400
        self.assertEqual(
            alice_client.patch(
                "/api/v1/links/prog_link",
                json={"behavior_rule": "password_protected"},
                headers=alice_headers,
            ).status_code,
            400,
        )
        # Switch to password_protected with password -> 200
        pw_patch = alice_client.patch(
            "/api/v1/links/prog_link",
            json={"behavior_rule": "password_protected", "password": "MySecretPassword!"},
            headers=alice_headers,
        )
        self.assertEqual(pw_patch.status_code, 200)
        self.assertTrue(pw_patch.get_json()["link"]["password_protected"])
        self.assertNotIn("password_hash", pw_patch.get_json()["link"])

        # Clear expiry, profile, and switch back to standard (must clear password_hash)
        reset_patch = alice_client.patch(
            "/api/v1/links/prog_link",
            json={
                "behavior_rule": "standard",
                "expires_at": None,
                "security_profile_id": None,
                "behavior_rule_id": None,
                "preview_title": "",
            },
            headers=alice_headers,
        )
        self.assertEqual(reset_patch.status_code, 200)
        r_link = reset_patch.get_json()["link"]
        self.assertEqual(r_link["behavior_rule"], "standard")
        self.assertFalse(r_link["password_protected"])
        self.assertIsNone(r_link["expires_at"])
        self.assertIsNone(r_link["security_profile_id"])
        self.assertIsNone(r_link["behavior_rule_id"])
        self.assertIsNone(r_link["preview_title"])

        conn = sqlite3.connect(self.db_path)
        stored_hash = conn.execute(
            "SELECT password_hash FROM links WHERE code = 'prog_link'"
        ).fetchone()[0]
        conn.close()
        self.assertIsNone(stored_hash)

        # Cross-user PATCH on rule/profile ownership fails
        self.assertEqual(
            alice_client.patch(
                "/api/v1/links/prog_link",
                json={"security_profile_id": bob_profile_id},
                headers=alice_headers,
            ).status_code,
            400,
        )
        # Bob (free) cannot list security profiles; Alice (elite_pro) only sees hers
        self.assertEqual(
            bob_client.get("/api/v1/security-profiles", headers=bob_headers).status_code,
            403,
        )
        alice_profiles = alice_client.get("/api/v1/security-profiles", headers=alice_headers)
        self.assertEqual(alice_profiles.status_code, 200)
        profile_names = [p["profile_name"] for p in alice_profiles.get_json()["security_profiles"]]
        self.assertEqual(profile_names, ["Alice Strict"])

        # Behavior rules strictly scoped to owner
        alice_rules = alice_client.get("/api/v1/behavior-rules", headers=alice_headers)
        self.assertEqual(alice_rules.status_code, 200)
        self.assertEqual(
            [r["rule_name"] for r in alice_rules.get_json()["behavior_rules"]],
            ["Alice Rule"],
        )

    def test_filters_and_bulk_actions(self):
        self._set_user_tier(self.alice_id, "elite_pro", days_valid=30)
        alice_client = self.flask_app.test_client()
        bob_client = self.flask_app.test_client()
        alice_token, _ = self._create_key_via_settings(alice_client, self.alice_id, "Alice Bulk")
        bob_token, _ = self._create_key_via_settings(bob_client, self.bob_id, "Bob Bulk")
        alice_headers = {"Authorization": f"Bearer {alice_token}"}
        bob_headers = {"Authorization": f"Bearer {bob_token}"}

        l1 = alice_client.post(
            "/api/v1/links",
            json={"primary_url": "https://alpha.example.com/100%_deal", "code": "promo_1"},
            headers=alice_headers,
        ).get_json()["link"]
        l2 = alice_client.post(
            "/api/v1/links",
            json={
                "primary_url": "https://beta.example.com/funnel",
                "code": "funnel_2",
                "behavior_rule": "progression",
            },
            headers=alice_headers,
        ).get_json()["link"]
        bob_link = bob_client.post(
            "/api/v1/links",
            json={"primary_url": "https://bob.example.com/private", "code": "bob_only"},
            headers=bob_headers,
        ).get_json()["link"]

        # Filter validation
        self.assertEqual(
            alice_client.get("/api/v1/links?state=Unknown", headers=alice_headers).status_code,
            400,
        )
        self.assertEqual(
            alice_client.get(
                "/api/v1/links?behavior_rule=invalid", headers=alice_headers
            ).status_code,
            400,
        )

        # LIKE wildcard escaping: '100%_' matches only l1, not arbitrary strings
        esc = alice_client.get("/api/v1/links?q=100%25_", headers=alice_headers)
        self.assertEqual(esc.status_code, 200)
        self.assertEqual([r["code"] for r in esc.get_json()["links"]], ["promo_1"])

        # behavior_rule filter
        prog_only = alice_client.get(
            "/api/v1/links?behavior_rule=progression", headers=alice_headers
        )
        self.assertEqual([r["code"] for r in prog_only.get_json()["links"]], ["funnel_2"])

        # Bulk validation errors
        self.assertEqual(
            alice_client.post(
                "/api/v1/links/bulk",
                json={"action": "archive", "codes": ["promo_1"]},
                headers=alice_headers,
            ).status_code,
            400,
        )
        self.assertEqual(
            alice_client.post(
                "/api/v1/links/bulk",
                json={"action": "pause", "link_ids": [l1["id"]], "codes": ["promo_1"]},
                headers=alice_headers,
            ).status_code,
            400,
        )

        # Bulk targeting only Bob's link returns 404 and leaves Bob's link untouched
        bob_target = alice_client.post(
            "/api/v1/links/bulk",
            json={"action": "pause", "codes": [bob_link["code"]]},
            headers=alice_headers,
        )
        self.assertEqual(bob_target.status_code, 404)
        self.assertEqual(
            bob_client.get(f"/api/v1/links/{bob_link['code']}", headers=bob_headers)
            .get_json()["link"]["state"],
            "Active",
        )

        # Bulk pause by codes (skips Bob's link)
        paused = alice_client.post(
            "/api/v1/links/bulk",
            json={"action": "pause", "codes": ["promo_1", "bob_only"]},
            headers=alice_headers,
        )
        self.assertEqual(paused.status_code, 200)
        p_data = paused.get_json()
        self.assertEqual(p_data["updated_codes"], ["promo_1"])
        self.assertEqual(p_data["skipped_codes"], ["bob_only"])

        # State filter respects Paused vs Active
        paused_list = alice_client.get("/api/v1/links?state=Paused", headers=alice_headers)
        self.assertEqual([r["code"] for r in paused_list.get_json()["links"]], ["promo_1"])
        active_list = alice_client.get("/api/v1/links?state=Active", headers=alice_headers)
        self.assertEqual([r["code"] for r in active_list.get_json()["links"]], ["funnel_2"])

        # Bulk resume skips auto_disabled; returns 409 when all matched links are auto_disabled
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE links SET auto_disabled = 1 WHERE id = ?", (l1["id"],))
        conn.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, ts) VALUES (?, 's1', 'h1', '2026-12-24T00:00:00Z')",
            (l2["id"],),
        )
        conn.execute(
            "INSERT INTO ddos_events (link_id, event_type, severity, detected_at) VALUES (?, 'burst', 2, '2026-12-24T00:00:00Z')",
            (l2["id"],),
        )
        conn.execute(
            "INSERT INTO ad_impressions (link_id, user_id, ad_type, ad_position, revenue, timestamp) VALUES (?, ?, 'large', 1, 0.01, '2026-12-24T00:00:00Z')",
            (l2["id"], self.alice_id),
        )
        conn.commit()
        conn.close()

        resume_blocked = alice_client.post(
            "/api/v1/links/bulk",
            json={"action": "resume", "link_ids": [l1["id"]]},
            headers=alice_headers,
        )
        self.assertEqual(resume_blocked.status_code, 409)

        # Clear auto_disabled and resume via link_ids
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE links SET auto_disabled = 0 WHERE id = ?", (l1["id"],))
        conn.commit()
        conn.close()
        resumed = alice_client.post(
            "/api/v1/links/bulk",
            json={"action": "resume", "link_ids": [l1["id"]]},
            headers=alice_headers,
        )
        self.assertEqual(resumed.status_code, 200)
        self.assertEqual(resumed.get_json()["updated_ids"], [l1["id"]])

        # Bulk delete cleans up visits, ddos_events, ad_impressions
        deleted = alice_client.post(
            "/api/v1/links/bulk",
            json={"action": "delete", "link_ids": [l1["id"], l2["id"], bob_link["id"]]},
            headers=alice_headers,
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(deleted.get_json()["deleted_count"], 2)
        self.assertEqual(deleted.get_json()["skipped_ids"], [bob_link["id"]])

        conn = sqlite3.connect(self.db_path)
        for tbl in ("visits", "ddos_events", "ad_impressions"):
            count = conn.execute(
                f"SELECT COUNT(*) FROM {tbl} WHERE link_id IN (?, ?)",
                (l1["id"], l2["id"]),
            ).fetchone()[0]
            self.assertEqual(count, 0)
        conn.close()

    def test_per_api_key_rate_limiting_and_headers(self):
        fake_now = [1000.0]
        self.flask_app.extensions["api_limiter"] = ApiKeyRateLimiter(
            max_requests=2,
            window_seconds=60,
            clock=lambda: fake_now[0],
        )
        alice_client = self.flask_app.test_client()
        bob_client = self.flask_app.test_client()
        alice_token, _ = self._create_key_via_settings(alice_client, self.alice_id, "Alice RL")
        bob_token, _ = self._create_key_via_settings(bob_client, self.bob_id, "Bob RL")
        alice_headers = {"Authorization": f"Bearer {alice_token}"}
        bob_headers = {"Authorization": f"Bearer {bob_token}"}

        r1 = alice_client.get("/api/v1/links", headers=alice_headers)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.headers.get("X-RateLimit-Limit"), "2")
        self.assertEqual(r1.headers.get("X-RateLimit-Remaining"), "1")

        r2 = alice_client.get("/api/v1/links", headers=alice_headers)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.headers.get("X-RateLimit-Remaining"), "0")

        r3 = alice_client.get("/api/v1/links", headers=alice_headers)
        self.assertEqual(r3.status_code, 429)
        self.assertEqual(r3.headers.get("X-RateLimit-Limit"), "2")
        self.assertEqual(r3.headers.get("X-RateLimit-Remaining"), "0")
        self.assertEqual(r3.headers.get("Retry-After"), "60")
        self.assertIn("retry_after", r3.get_json())

        # Bob has an independent API key quota
        bob_resp = bob_client.get("/api/v1/links", headers=bob_headers)
        self.assertEqual(bob_resp.status_code, 200)
        self.assertEqual(bob_resp.headers.get("X-RateLimit-Remaining"), "1")

        # Advancing past sliding window restores Alice's quota
        fake_now[0] += 60.1
        r4 = alice_client.get("/api/v1/links", headers=alice_headers)
        self.assertEqual(r4.status_code, 200)
        self.assertEqual(r4.headers.get("X-RateLimit-Remaining"), "1")

    def test_create_link_explicit_null_optional_urls_default_to_primary(self):
        token, _ = self._create_key_via_settings(self.client, self.alice_id, "Null URL Key")
        headers = {"Authorization": f"Bearer {token}"}

        both_null = self.client.post(
            "/api/v1/links",
            json={
                "primary_url": "https://example.com/primary",
                "returning_url": None,
                "cta_url": None,
                "code": "null_both",
            },
            headers=headers,
        )
        self.assertEqual(both_null.status_code, 201)
        link = both_null.get_json()["link"]
        self.assertEqual(link["returning_url"], "https://example.com/primary")
        self.assertEqual(link["cta_url"], "https://example.com/primary")

        # One explicit null plus one explicit value: only the null defaults.
        one_null = self.client.post(
            "/api/v1/links",
            json={
                "primary_url": "https://example.com/one",
                "returning_url": None,
                "cta_url": "https://example.com/cta",
                "code": "null_one",
            },
            headers=headers,
        )
        self.assertEqual(one_null.status_code, 201)
        link = one_null.get_json()["link"]
        self.assertEqual(link["returning_url"], "https://example.com/one")
        self.assertEqual(link["cta_url"], "https://example.com/cta")

        # Non-null invalid values are still rejected.
        invalid = self.client.post(
            "/api/v1/links",
            json={
                "primary_url": "https://example.com/bad",
                "returning_url": "javascript:alert(1)",
            },
            headers=headers,
        )
        self.assertEqual(invalid.status_code, 400)

    def test_check_health_endpoint_ownership_and_result(self):
        alice_client = self.flask_app.test_client()
        bob_client = self.flask_app.test_client()
        alice_token, _ = self._create_key_via_settings(alice_client, self.alice_id, "Health Key")
        bob_token, _ = self._create_key_via_settings(bob_client, self.bob_id, "Bob Health Key")
        alice_headers = {"Authorization": f"Bearer {alice_token}"}
        bob_headers = {"Authorization": f"Bearer {bob_token}"}

        created = alice_client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com/health", "code": "health_link"},
            headers=alice_headers,
        )
        self.assertEqual(created.status_code, 201)
        link_id = created.get_json()["link"]["id"]

        checked_at = utcnow().isoformat()

        def fake_check(checked_link_id, app_hosts=None):
            conn = sqlite3.connect(self.db_path)
            conn.execute(
                "UPDATE links SET health_status = ?, last_http_status = ?, "
                "last_health_check_at = ? WHERE id = ?",
                ("healthy", 200, checked_at, checked_link_id),
            )
            conn.commit()
            conn.close()
            return {
                "link_id": checked_link_id,
                "code": "health_link",
                "health_status": "healthy",
                "last_http_status": 200,
                "last_health_check_at": checked_at,
                "error": None,
            }

        with mock.patch(
            "routes.api.check_link_health_by_id", side_effect=fake_check
        ) as probe:
            # Unauthenticated, non-owner, and missing-link requests never probe.
            # (An invalid Bearer token: a tokenless POST is CSRF-blocked
            # before auth runs, matching POST /api/v1/links.)
            anon_client = self.flask_app.test_client()
            self.assertEqual(
                anon_client.post(
                    "/api/v1/links/health_link/check-health",
                    headers={"Authorization": "Bearer bad_token"},
                ).status_code,
                401,
            )
            self.assertEqual(
                bob_client.post(
                    "/api/v1/links/health_link/check-health", headers=bob_headers
                ).status_code,
                403,
            )
            self.assertEqual(
                alice_client.post(
                    "/api/v1/links/does_not_exist/check-health", headers=alice_headers
                ).status_code,
                404,
            )
            probe.assert_not_called()

            resp = alice_client.post(
                "/api/v1/links/health_link/check-health", headers=alice_headers
            )

        self.assertEqual(resp.status_code, 200)
        probe.assert_called_once()
        self.assertEqual(probe.call_args.args[0], link_id)
        self.assertIn("app_hosts", probe.call_args.kwargs)
        body = resp.get_json()
        self.assertEqual(body["code"], "health_link")
        self.assertEqual(body["link_id"], link_id)
        self.assertEqual(body["health_status"], "healthy")
        self.assertEqual(body["last_http_status"], 200)
        self.assertEqual(body["last_health_check_at"], checked_at)
        self.assertIsNone(body["error"])
        self.assertEqual(body["link"]["health_status"], "healthy")
        self.assertEqual(body["link"]["last_http_status"], 200)
        self.assertEqual(body["link"]["last_health_check_at"], checked_at)

    def test_analytics_overview_respects_retention_and_ownership(self):
        alice_client = self.flask_app.test_client()
        bob_client = self.flask_app.test_client()
        alice_token, _ = self._create_key_via_settings(alice_client, self.alice_id, "Overview Key")
        bob_token, _ = self._create_key_via_settings(bob_client, self.bob_id, "Bob Overview Key")
        alice_headers = {"Authorization": f"Bearer {alice_token}"}
        bob_headers = {"Authorization": f"Bearer {bob_token}"}

        link_ids = {}
        for client, headers, code in (
            (alice_client, alice_headers, "overview_a"),
            (alice_client, alice_headers, "overview_b"),
            (bob_client, bob_headers, "overview_bob"),
        ):
            created = client.post(
                "/api/v1/links",
                json={"primary_url": f"https://example.com/{code}", "code": code},
                headers=headers,
            )
            self.assertEqual(created.status_code, 201)
            link_ids[code] = created.get_json()["link"]["id"]

        recent_ts = (utcnow() - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        old_ts = (utcnow() - timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO user_preferences (user_id, analytics_retention) VALUES (?, ?)",
            (self.alice_id, 30),
        )
        for code, session, ts, suspicious in (
            ("overview_a", "s_recent", recent_ts, 0),
            ("overview_a", "s_old", old_ts, 1),
            ("overview_b", "s_recent", recent_ts, 1),
            ("overview_bob", "s_bob", recent_ts, 0),
        ):
            conn.execute(
                "INSERT INTO visits (link_id, session_id, ip_hash, ts, country, device, "
                "is_suspicious) VALUES (?, ?, 'h', ?, 'India', 'Desktop', ?)",
                (link_ids[code], session, ts, suspicious),
            )
        conn.commit()
        conn.close()

        self.assertEqual(alice_client.get("/api/v1/analytics/overview").status_code, 401)

        resp = alice_client.get("/api/v1/analytics/overview", headers=alice_headers)
        self.assertEqual(resp.status_code, 200)
        overview = resp.get_json()
        # Old (retention-expired) and Bob's visits are excluded.
        self.assertEqual(overview["total_links"], 2)
        self.assertEqual(overview["total_clicks"], 2)
        self.assertEqual(overview["unique_visitors"], 1)
        self.assertEqual(overview["suspicious_clicks"], 1)
        self.assertEqual(overview["status_counts"], {"Active": 2})
        self.assertEqual(
            overview["daily_clicks"],
            [{"date": recent_ts[:10], "count": 2}],
        )
        self.assertEqual(
            {row["code"]: row["clicks"] for row in overview["top_links"]},
            {"overview_a": 1, "overview_b": 1},
        )

        # Retention 0 means keep visits forever, so the old visit counts.
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "UPDATE user_preferences SET analytics_retention = 0 WHERE user_id = ?",
            (self.alice_id,),
        )
        conn.commit()
        conn.close()

        forever = alice_client.get(
            "/api/v1/analytics/overview", headers=alice_headers
        ).get_json()
        self.assertEqual(forever["total_clicks"], 3)
        self.assertEqual(forever["unique_visitors"], 2)
        self.assertEqual(forever["suspicious_clicks"], 2)

    def test_openapi_schema_and_documentation(self):
        spec_resp = self.client.get("/api/v1/openapi.json")
        self.assertEqual(spec_resp.status_code, 200)
        spec = spec_resp.get_json()
        self.assertTrue(spec["openapi"].startswith("3."))
        self.assertIn("bearerAuth", spec["components"]["securitySchemes"])
        for path in (
            "/links",
            "/links/bulk",
            "/links/{code}",
            "/links/{code}/stats",
            "/links/{code}/check-health",
            "/analytics/overview",
            "/behavior-rules",
            "/security-profiles",
            "/openapi.json",
        ):
            self.assertIn(path, spec["paths"])
        self.assertIn("post", spec["paths"]["/links/{code}/check-health"])
        self.assertIn("get", spec["paths"]["/analytics/overview"])

        # Link schema must mirror _serialize_link(), health fields included.
        link_props = spec["components"]["schemas"]["Link"]["properties"]
        for field in ("health_status", "last_http_status", "last_health_check_at"):
            self.assertIn(field, link_props)
            self.assertTrue(link_props[field]["nullable"])
        create_props = spec["components"]["schemas"]["LinkCreate"]["properties"]
        for field in ("returning_url", "cta_url"):
            self.assertTrue(create_props[field]["nullable"])

        doc_resp = self.client.get("/documentation")
        self.assertEqual(doc_resp.status_code, 200)
        doc_html = doc_resp.data.decode("utf-8")
        self.assertIn('id="api-v1"', doc_html)
        self.assertIn("/api/v1/openapi.json", doc_html)
        self.assertIn("/api/v1/links/&lt;code&gt;/check-health", doc_html)
        self.assertIn("/api/v1/analytics/overview", doc_html)
        self.assertIn("health_status", doc_html)

    def test_rfc7807_problem_details_for_all_api_error_handlers(self):
        from flask import abort

        self.flask_app.config["PROPAGATE_EXCEPTIONS"] = False
        expected_titles = {
            400: "Bad Request",
            401: "Unauthorized",
            403: "Forbidden",
            404: "Not Found",
            429: "Too Many Requests",
            500: "Internal Server Error",
        }

        @self.flask_app.route("/api/v1/_test_abort/<int:status_code>")
        def _abort_route(status_code):
            abort(status_code)

        @self.flask_app.route("/api/v1/_test_crash")
        def _crash_route():
            raise RuntimeError("boom")

        for status_code, title in expected_titles.items():
            path = (
                "/api/v1/_test_crash"
                if status_code == 500
                else (
                    "/api/v1/does-not-exist"
                    if status_code == 404
                    else f"/api/v1/_test_abort/{status_code}"
                )
            )
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, status_code)
            self.assertEqual(resp.mimetype, "application/problem+json")
            body = resp.get_json()
            self.assertEqual(body["status"], status_code)
            self.assertEqual(body["title"], title)
            self.assertIsInstance(body["type"], str)
            self.assertTrue(body["type"])
            self.assertIsInstance(body["detail"], str)
            self.assertTrue(body["detail"])

    def test_expired_paid_tier_enforces_free_quota_and_expiry(self):
        self._set_user_tier(self.alice_id, "elite_pro", days_valid=-1)
        token, _ = self._create_key_via_settings(self.client, self.alice_id, "Expired Key")
        headers = {"Authorization": f"Bearer {token}"}

        # Default link expiration should be capped at the free tier 7-day window
        before = utcnow()
        first = self.client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com/expired-0"},
            headers=headers,
        )
        self.assertEqual(first.status_code, 201)
        expires_at = first.get_json()["link"]["expires_at"]
        self.assertIsNotNone(expires_at)
        expected_max = before + timedelta(days=config.MEMBERSHIP_TIERS["free"]["validity_days"], minutes=1)
        from datetime import datetime
        self.assertLessEqual(datetime.fromisoformat(expires_at), expected_max)

        # Explicitly clearing or extending expiry beyond 7 days is rejected with 403
        self.assertEqual(
            self.client.post(
                "/api/v1/links",
                json={"primary_url": "https://example.com/no-exp", "expires_at": None},
                headers=headers,
            ).status_code,
            403,
        )
        far_future = (utcnow() + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertEqual(
            self.client.post(
                "/api/v1/links",
                json={"primary_url": "https://example.com/far-exp", "expires_at": far_future},
                headers=headers,
            ).status_code,
            403,
        )

        # Quota is capped at the free tier limit (10 links)
        max_links = config.MEMBERSHIP_TIERS["free"]["max_links"]
        for i in range(1, max_links):
            resp = self.client.post(
                "/api/v1/links",
                json={"primary_url": f"https://example.com/expired-{i}"},
                headers=headers,
            )
            self.assertEqual(resp.status_code, 201)

        over_limit = self.client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com/expired-overflow"},
            headers=headers,
        )
        self.assertEqual(over_limit.status_code, 403)
        self.assertEqual(over_limit.mimetype, "application/problem+json")

    def test_get_link_stats_respects_analytics_retention(self):
        token, _ = self._create_key_via_settings(self.client, self.alice_id, "Retention Key")
        headers = {"Authorization": f"Bearer {token}"}

        created = self.client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com/retained", "code": "ret_link"},
            headers=headers,
        )
        self.assertEqual(created.status_code, 201)
        link_id = created.get_json()["link"]["id"]

        recent_ts = (utcnow() - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        old_ts = (utcnow() - timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO user_preferences (user_id, analytics_retention) VALUES (?, ?)",
            (self.alice_id, 30),
        )
        conn.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, ts, country, device, is_suspicious) "
            "VALUES (?, 's_recent', 'h1', ?, 'India', 'Desktop', 0)",
            (link_id, recent_ts),
        )
        conn.execute(
            "INSERT INTO visits (link_id, session_id, ip_hash, ts, country, device, is_suspicious) "
            "VALUES (?, 's_old', 'h2', ?, 'Canada', 'Mobile', 1)",
            (link_id, old_ts),
        )
        conn.commit()
        conn.close()

        stats_resp = self.client.get("/api/v1/links/ret_link/stats", headers=headers)
        self.assertEqual(stats_resp.status_code, 200)
        stats = stats_resp.get_json()
        self.assertEqual(stats["total_clicks"], 1)
        self.assertEqual(stats["unique_visitors"], 1)
        self.assertEqual(stats["suspicious_clicks"], 0)
        self.assertEqual(stats["top_countries"], [{"country": "India", "count": 1}])
        self.assertEqual(stats["top_devices"], [{"device": "Desktop", "count": 1}])

        # Retention 0 means keep visits forever
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "UPDATE user_preferences SET analytics_retention = 0 WHERE user_id = ?",
            (self.alice_id,),
        )
        conn.commit()
        conn.close()

        forever_resp = self.client.get("/api/v1/links/ret_link/stats", headers=headers)
        self.assertEqual(forever_resp.status_code, 200)
        forever_stats = forever_resp.get_json()
        self.assertEqual(forever_stats["total_clicks"], 2)
        self.assertEqual(forever_stats["unique_visitors"], 2)
        self.assertEqual(forever_stats["suspicious_clicks"], 1)

    def test_url_control_characters_rejected_on_create_and_update(self):
        token, _ = self._create_key_via_settings(self.client, self.alice_id, "URL Key")
        headers = {"Authorization": f"Bearer {token}"}

        bad_urls = (
            "https://example.com\n",
            "https://example.com\r\n",
            "\rhttps://example.com",
            "https://example.com/path\nwith-newline",
            "https://example.com\t",
            " https://example.com ",
        )
        for bad_url in bad_urls:
            for field in ("primary_url", "returning_url", "cta_url"):
                payload = {"primary_url": "https://example.com/ok", field: bad_url}
                resp = self.client.post("/api/v1/links", json=payload, headers=headers)
                self.assertEqual(resp.status_code, 400, f"Expected 400 for POST {field}={bad_url!r}")

        created = self.client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com/clean", "code": "url_ok"},
            headers=headers,
        )
        self.assertEqual(created.status_code, 201)

        for bad_url in bad_urls:
            for field in ("primary_url", "returning_url", "cta_url"):
                resp = self.client.patch(
                    "/api/v1/links/url_ok",
                    json={field: bad_url},
                    headers=headers,
                )
                self.assertEqual(resp.status_code, 400, f"Expected 400 for PATCH {field}={bad_url!r}")

    def test_delete_link_cleans_up_unreferenced_preview_upload(self):
        upload_dir = os.path.join(self.tmpdir.name, "uploads")
        os.makedirs(upload_dir, exist_ok=True)
        self.flask_app.config["UPLOAD_FOLDER"] = upload_dir

        orphan_name = "orphan_preview.png"
        orphan_path = os.path.join(upload_dir, orphan_name)
        with open(orphan_path, "wb") as f:
            f.write(b"png-orphan")

        shared_name = "shared_preview.png"
        shared_path = os.path.join(upload_dir, shared_name)
        with open(shared_path, "wb") as f:
            f.write(b"png-shared")

        token, _ = self._create_key_via_settings(self.client, self.alice_id, "Cleanup Key")
        headers = {"Authorization": f"Bearer {token}"}

        for code, img_name in (
            ("prev_orphan", orphan_name),
            ("prev_shared_1", shared_name),
            ("prev_shared_2", shared_name),
        ):
            resp = self.client.post(
                "/api/v1/links",
                json={
                    "primary_url": f"https://example.com/{code}",
                    "code": code,
                    "preview_image": img_name,
                },
                headers=headers,
            )
            self.assertEqual(resp.status_code, 201)

        # Deleting a link whose preview image is unreferenced removes the file
        del_orphan = self.client.delete("/api/v1/links/prev_orphan", headers=headers)
        self.assertEqual(del_orphan.status_code, 200)
        self.assertFalse(os.path.exists(orphan_path))

        # Deleting one link sharing a preview image keeps the file until no link references it
        del_shared_1 = self.client.delete("/api/v1/links/prev_shared_1", headers=headers)
        self.assertEqual(del_shared_1.status_code, 200)
        self.assertTrue(os.path.exists(shared_path))

        del_shared_2 = self.client.delete("/api/v1/links/prev_shared_2", headers=headers)
        self.assertEqual(del_shared_2.status_code, 200)
        self.assertFalse(os.path.exists(shared_path))

    def test_api_key_and_v1_mutations_record_audit_logs_without_secrets(self):
        raw_token, csrf = self._create_key_via_settings(self.client, self.alice_id, "Audit Key")
        key_prefix = raw_token[:12]
        headers = {"Authorization": f"Bearer {raw_token}"}

        # Failed mutation should not record an audit row
        bad = self.client.post(
            "/api/v1/links",
            json={"primary_url": "javascript:alert(1)"},
            headers=headers,
        )
        self.assertEqual(bad.status_code, 400)

        # POST /api/v1/links
        c1 = self.client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com/a", "code": "audit_a"},
            headers=headers,
        )
        self.assertEqual(c1.status_code, 201)
        c2 = self.client.post(
            "/api/v1/links",
            json={"primary_url": "https://example.com/b", "code": "audit_b"},
            headers=headers,
        )
        self.assertEqual(c2.status_code, 201)

        # PATCH /api/v1/links/<code>
        patched = self.client.patch(
            "/api/v1/links/audit_a",
            json={"state": "Paused"},
            headers=headers,
        )
        self.assertEqual(patched.status_code, 200)

        # POST /api/v1/links/bulk (pause, resume, delete)
        bulk_pause = self.client.post(
            "/api/v1/links/bulk",
            json={"action": "pause", "codes": ["audit_a", "audit_b"]},
            headers=headers,
        )
        self.assertEqual(bulk_pause.status_code, 200)
        bulk_resume = self.client.post(
            "/api/v1/links/bulk",
            json={"action": "resume", "codes": ["audit_b"]},
            headers=headers,
        )
        self.assertEqual(bulk_resume.status_code, 200)
        bulk_del = self.client.post(
            "/api/v1/links/bulk",
            json={"action": "delete", "codes": ["audit_b"]},
            headers=headers,
        )
        self.assertEqual(bulk_del.status_code, 200)

        # DELETE /api/v1/links/<code>
        deleted = self.client.delete("/api/v1/links/audit_a", headers=headers)
        self.assertEqual(deleted.status_code, 200)

        # Revoke API key
        conn = sqlite3.connect(self.db_path)
        key_id = conn.execute(
            "SELECT id FROM api_keys WHERE user_id = ?", (self.alice_id,)
        ).fetchone()[0]
        conn.close()
        revoke = self.client.post(
            f"/settings/api-keys/{key_id}/revoke",
            data={"csrf_token": csrf},
            follow_redirects=True,
        )
        self.assertEqual(revoke.status_code, 200)

        # Inspect recorded user_activity rows
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute(
            "SELECT activity_type, details FROM user_activity WHERE user_id = ? ORDER BY id ASC",
            (self.alice_id,),
        ).fetchall()
        conn.close()

        types = [r[0] for r in rows]
        details_all = "\n".join(r[1] or "" for r in rows)
        for expected in (
            "create_api_key",
            "create_link",
            "update_link",
            "bulk_pause_links",
            "bulk_resume_links",
            "bulk_delete_links",
            "delete_link",
            "revoke_api_key",
        ):
            self.assertIn(expected, types)
        self.assertEqual(types.count("create_link"), 2)
        self.assertIn("Audit Key", details_all)
        self.assertIn(key_prefix, details_all)
        self.assertNotIn(raw_token, details_all)

        # Verify badge/icon mappings exist for all new activity types
        for act_type in (
            "create_api_key",
            "revoke_api_key",
            "update_link",
            "bulk_pause_links",
            "bulk_resume_links",
            "bulk_delete_links",
        ):
            self.assertNotEqual(admin_panel.get_activity_badge_color(act_type), "secondary")
            self.assertNotEqual(admin_panel.get_activity_icon(act_type), "circle")

    def test_http_exceptions_return_problem_json_for_api_v1(self):
        token, _ = self._create_key_via_settings(self.client, self.alice_id, "HTTP Error Key")
        headers = {"Authorization": f"Bearer {token}"}

        # 405 Method Not Allowed on /api/v1/* returns problem+json and preserves Allow
        method_resp = self.client.delete("/api/v1/links", headers=headers)
        self.assertEqual(method_resp.status_code, 405)
        self.assertEqual(method_resp.mimetype, "application/problem+json")
        method_body = method_resp.get_json()
        self.assertEqual(method_body["status"], 405)
        self.assertEqual(method_body["title"], "Method Not Allowed")
        self.assertTrue(method_body["detail"])
        self.assertEqual(method_body["type"], "https://httpstatuses.io/405")
        self.assertEqual(method_body["instance"], "/api/v1/links")
        allow_header = method_resp.headers.get("Allow", "")
        allowed_methods = {m.strip() for m in allow_header.split(",") if m.strip()}
        self.assertIn("GET", allowed_methods)
        self.assertIn("POST", allowed_methods)

        # 413 Request Entity Too Large on /api/v1/* returns problem+json
        orig_max_len = self.flask_app.config.get("MAX_CONTENT_LENGTH")
        self.flask_app.config["MAX_CONTENT_LENGTH"] = 16
        try:
            large_resp = self.client.post(
                "/api/v1/links",
                data='{"primary_url":"https://example.com/too-large-payload"}',
                content_type="application/json",
                headers=headers,
            )
        finally:
            self.flask_app.config["MAX_CONTENT_LENGTH"] = orig_max_len
        self.assertEqual(large_resp.status_code, 413)
        self.assertEqual(large_resp.mimetype, "application/problem+json")
        large_body = large_resp.get_json()
        self.assertEqual(large_body["status"], 413)
        self.assertEqual(large_body["title"], "Request Entity Too Large")
        self.assertTrue(large_body["detail"])
        self.assertEqual(large_body["type"], "https://httpstatuses.io/413")
        self.assertEqual(large_body["instance"], "/api/v1/links")

        # 415 Unsupported Media Type on /api/v1/* returns problem+json
        # Register the test route on a fresh app before its first request.
        from flask import abort

        media_app = app_module.create_app()
        media_app.config["TESTING"] = True
        media_app.config["CSRF_ENABLED"] = True

        @media_app.route("/api/v1/_test-415", methods=["POST"])
        def _test_415():
            abort(415)

        media_resp = media_app.test_client().post(
            "/api/v1/_test-415",
            data="plain text",
            content_type="text/plain",
            headers=headers,
        )
        self.assertEqual(media_resp.status_code, 415)
        self.assertEqual(media_resp.mimetype, "application/problem+json")
        media_body = media_resp.get_json()
        self.assertEqual(media_body["status"], 415)
        self.assertEqual(media_body["title"], "Unsupported Media Type")
        self.assertTrue(media_body["detail"])
        self.assertEqual(media_body["type"], "https://httpstatuses.io/415")
        self.assertEqual(media_body["instance"], "/api/v1/_test-415")

        # Existing non-Bearer CSRF 403 and 404 contracts remain unchanged
        csrf_resp = self.client.delete("/api/v1/links")
        self.assertEqual(csrf_resp.status_code, 403)
        self.assertEqual(csrf_resp.mimetype, "application/problem+json")

        not_found_resp = self.client.get("/api/v1/does-not-exist", headers=headers)
        self.assertEqual(not_found_resp.status_code, 404)
        self.assertEqual(not_found_resp.mimetype, "application/problem+json")
        self.assertEqual(not_found_resp.get_json()["detail"], "Endpoint not found")

        # Non-API HTTPException preserves Werkzeug HTML response and Allow header
        html_405 = self.client.get("/toggle-link/1")
        self.assertEqual(html_405.status_code, 405)
        self.assertEqual(html_405.mimetype, "text/html")
        self.assertIn("POST", html_405.headers.get("Allow", ""))

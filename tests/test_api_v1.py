import hashlib
import os
import re
import sqlite3
import tempfile
import unittest

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

from werkzeug.security import generate_password_hash

import admin_panel
import app as app_module
import config
import database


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
        self.assertIn("revoked", api_resp.get_json()["error"].lower())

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
        self.assertIn("limit", over_limit.get_json()["error"].lower())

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

"""Regression tests for removing hardcoded admin password and IP2Location fallback key."""

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from werkzeug.security import generate_password_hash

import admin_panel
import app as app_module
import config
import database
import utils

MODULES = (config, database, app_module, admin_panel)
REPO_ROOT = Path(__file__).resolve().parent.parent


class TestNoHardcodedCredentials(unittest.TestCase):
    def test_source_files_do_not_contain_hardcoded_secrets(self):
        admin_src = (REPO_ROOT / "admin_panel.py").read_text(encoding="utf-8")
        utils_src = (REPO_ROOT / "utils.py").read_text(encoding="utf-8")
        login_tpl = (REPO_ROOT / "templates" / "admin" / "login.html").read_text(encoding="utf-8")

        self.assertNotIn("admin123", admin_src)
        self.assertNotIn("admin123", login_tpl)
        self.assertNotIn("E7A157580629094000305F862A145025", utils_src)
        self.assertFalse(hasattr(admin_panel, "ADMIN_PASSWORD_HASH"))


class TestIP2LocationFallbackWithoutKey(unittest.TestCase):
    def setUp(self):
        utils.geo_cache.clear()
        utils.isp_cache.clear()
        utils._public_ip_cache.clear()

    def tearDown(self):
        utils.geo_cache.clear()
        utils.isp_cache.clear()
        utils._public_ip_cache.clear()

    def test_skips_ip2location_and_falls_back_to_ip_api_when_key_unset(self):
        ip_api_resp = MagicMock()
        ip_api_resp.status_code = 200
        ip_api_resp.json.return_value = {
            "status": "success",
            "country": "Germany",
            "countryCode": "DE",
            "regionName": "Hesse",
            "city": "Frankfurt",
            "lat": 50.11,
            "lon": 8.68,
            "timezone": "Europe/Berlin",
            "isp": "Example ISP",
            "org": "Example Org",
        }

        clean_env = {k: v for k, v in os.environ.items() if k != "IP2LOCATION_API_KEY"}
        with patch.dict(os.environ, clean_env, clear=True), \
             patch("utils.requests.get", return_value=ip_api_resp) as mock_get:
            result = utils.get_api_location("8.8.4.4")

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["country"], "Germany")
        self.assertEqual(result["city"], "Frankfurt")
        self.assertEqual(mock_get.call_count, 1)
        called_url = mock_get.call_args[0][0]
        self.assertIn("ip-api.com", called_url)
        self.assertNotIn("ip2location.io", called_url)

    def test_whitespace_api_key_does_not_call_ip2location_or_crash_on_fallback_failure(self):
        with patch.dict(os.environ, {"IP2LOCATION_API_KEY": "   "}, clear=False), \
             patch("utils.requests.get", side_effect=RuntimeError("network down")) as mock_get:
            result = utils.get_api_location("1.1.1.1")

        self.assertEqual(result, {"status": "fail"})
        self.assertEqual(mock_get.call_count, 1)
        self.assertIn("ip-api.com", mock_get.call_args[0][0])

    def test_uses_configured_ip2location_key_when_present(self):
        ip2_resp = MagicMock()
        ip2_resp.status_code = 200
        ip2_resp.json.return_value = {
            "country_name": "Japan",
            "country_code": "JP",
            "region_name": "Tokyo",
            "city_name": "Tokyo",
            "latitude": 35.68,
            "longitude": 139.69,
            "time_zone": "+09:00",
            "isp": "NTT",
            "as": "AS4713",
        }

        with patch.dict(os.environ, {"IP2LOCATION_API_KEY": "custom-test-key"}, clear=False), \
             patch("utils.requests.get", return_value=ip2_resp) as mock_get:
            result = utils.get_api_location("9.9.9.9")

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["country"], "Japan")
        self.assertEqual(mock_get.call_count, 1)
        self.assertIn("api.ip2location.io/?key=custom-test-key", mock_get.call_args[0][0])


class TestAdminLoginCredentials(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "admin_creds.db")
        self.original_dbs = [m.DATABASE for m in MODULES]
        for m in MODULES:
            m.DATABASE = self.db_path

        clean_env = {
            k: v for k, v in os.environ.items()
            if k not in ("ADMIN_PASSWORD", "ADMIN_PASSWORD_HASH")
        }
        clean_env["AUTH_RATE_LIMIT_BYPASS"] = "1"
        self.env_patcher = patch.dict(os.environ, clean_env, clear=True)
        self.env_patcher.start()

        self.app = app_module.create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self):
        self.env_patcher.stop()
        for m, path in zip(MODULES, self.original_dbs):
            m.DATABASE = path
        self.tmpdir.cleanup()

    def _query(self, sql, *args):
        conn = sqlite3.connect(self.db_path)
        try:
            rows = conn.execute(sql, args).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def test_unconfigured_admin_does_not_seed_default_and_fails_closed(self):
        rows = self._query("SELECT username FROM admin_users")
        self.assertEqual(rows, [])

        resp = self.client.post("/admin/login", data={"password": "admin123"})
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"not configured", resp.data)
        self.assertEqual(self.client.get("/admin/dashboard").status_code, 302)

    def test_env_admin_password_authenticates_and_rejects_default(self):
        with patch.dict(os.environ, {"ADMIN_PASSWORD": "S3cure!Pass"}, clear=False):
            self.client.post("/admin/login", data={"password": "admin123"})
            self.assertEqual(self.client.get("/admin/dashboard").status_code, 302)

            resp = self.client.post("/admin/login", data={"password": "S3cure!Pass"})
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/admin/dashboard", resp.location)
            self.assertEqual(self.client.get("/admin/dashboard").status_code, 200)

    def test_env_admin_password_hash_takes_precedence_and_handles_malformed_hash(self):
        pw_hash = generate_password_hash("Hashed!Secret")
        with patch.dict(
            os.environ,
            {"ADMIN_PASSWORD_HASH": pw_hash, "ADMIN_PASSWORD": "Plain!Secret"},
            clear=False,
        ):
            self.client.post("/admin/login", data={"password": "Plain!Secret"})
            self.assertEqual(self.client.get("/admin/dashboard").status_code, 302)

            resp = self.client.post("/admin/login", data={"password": "Hashed!Secret"})
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(self.client.get("/admin/dashboard").status_code, 200)

        self.client.get("/admin/logout")
        with patch.dict(os.environ, {"ADMIN_PASSWORD_HASH": "not-a-valid-hash"}, clear=False):
            resp = self.client.post("/admin/login", data={"password": "anything"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(self.client.get("/admin/dashboard").status_code, 302)

    def test_database_admin_users_fallback_respects_is_active(self):
        inactive_hash = generate_password_hash("inactive-pass")
        active_hash = generate_password_hash("active-db-pass")
        self._query(
            "INSERT INTO admin_users (username, password_hash, is_active) VALUES (?, ?, ?)",
            "old_admin",
            inactive_hash,
            0,
        )
        self._query(
            "INSERT INTO admin_users (username, password_hash, is_active) VALUES (?, ?, ?)",
            "db_admin",
            active_hash,
            1,
        )

        self.client.post("/admin/login", data={"password": "inactive-pass"})
        self.assertEqual(self.client.get("/admin/dashboard").status_code, 302)

        resp = self.client.post("/admin/login", data={"password": "active-db-pass"})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.client.get("/admin/dashboard").status_code, 200)


if __name__ == "__main__":
    unittest.main()

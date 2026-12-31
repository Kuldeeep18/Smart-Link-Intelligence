"""Regression tests for behavior-rule, preview URL, and preview-file cleanup (#137)."""

import hashlib
import io
import json
import os
import socket
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

import admin_panel
import app as app_module
import config
import database


class LinkInputCleanupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "test.db")
        self.upload_dir = os.path.join(self.tmp.name, "uploads")
        os.makedirs(self.upload_dir, exist_ok=True)

        # SSRF validation resolves destination hosts; pin DNS to a public IP
        # so these tests don't depend on the runner's resolver.
        dns_patcher = patch(
            "utils.socket.getaddrinfo",
            side_effect=lambda host, port, *a, **k: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 80))
            ],
        )
        dns_patcher.start()
        self.addCleanup(dns_patcher.stop)

        for mod in (database, admin_panel, config, app_module):
            patcher = patch.object(mod, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.flask_app.config["UPLOAD_FOLDER"] = self.upload_dir
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier) VALUES (?, ?, ?, ?)",
            ("alice", "alice@example.com", "hash", "pro"),
        )
        self.user_id = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
            sess["username"] = "alice"

    def _conn(self):
        return sqlite3.connect(self.db_path)

    def test_create_rejects_unknown_behavior_rule(self):
        response = self.client.post(
            "/create",
            data={
                "primary_url": "https://example.com",
                "behavior_rule": "drop_table",
                "code": "bad-rule",
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        conn = self._conn()
        count = conn.execute("SELECT COUNT(*) FROM links WHERE code = ?", ("bad-rule",)).fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

    def test_update_rejects_unknown_behavior_rule(self):
        conn = self._conn()
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, behavior_rule, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
            (self.user_id, "upd1", "https://example.com", "standard"),
        ).lastrowid
        conn.commit()
        conn.close()

        response = self.client.post(
            "/update-link",
            data=json.dumps(
                {
                    "link_id": link_id,
                    "primary_url": "https://example.com",
                    "behavior_rule": "javascript:alert(1)",
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        conn = self._conn()
        rule = conn.execute("SELECT behavior_rule FROM links WHERE id = ?", (link_id,)).fetchone()[0]
        conn.close()
        self.assertEqual(rule, "standard")

    def test_create_rejects_javascript_preview_url(self):
        response = self.client.post(
            "/create",
            data={
                "primary_url": "https://example.com",
                "behavior_rule": "standard",
                "code": "js-preview",
                "preview_image_url": "javascript:alert(1)",
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        conn = self._conn()
        count = conn.execute("SELECT COUNT(*) FROM links WHERE code = ?", ("js-preview",)).fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

    def test_create_sanitizes_preview_text_and_rejects_overlong_values(self):
        valid = self.client.post(
            "/create",
            data={
                "primary_url": "https://example.com",
                "behavior_rule": "standard",
                "code": "clean-text",
                "preview_title": "  Café\u0000 title  ",
                "preview_description": "First line\nSecond line\u0007",
            },
            follow_redirects=False,
        )
        self.assertEqual(valid.status_code, 302)

        conn = self._conn()
        row = conn.execute(
            "SELECT preview_title, preview_description FROM links WHERE code = ?",
            ("clean-text",),
        ).fetchone()
        conn.close()
        self.assertEqual(row, ("Café title", "First line\nSecond line"))

        for code, field, value in (
            ("long-title", "preview_title", "x" * 201),
            ("long-desc", "preview_description", "x" * 1001),
        ):
            response = self.client.post(
                "/create",
                data={
                    "primary_url": "https://example.com",
                    "behavior_rule": "standard",
                    "code": code,
                    field: value,
                },
                follow_redirects=False,
            )
            self.assertEqual(response.status_code, 400, response.get_data(as_text=True))
            conn = self._conn()
            count = conn.execute(
                "SELECT COUNT(*) FROM links WHERE code = ?", (code,)
            ).fetchone()[0]
            conn.close()
            self.assertEqual(count, 0)

    def test_create_preview_validation_runs_before_upload(self):
        response = self.client.post(
            "/create",
            data={
                "primary_url": "https://example.com",
                "behavior_rule": "standard",
                "code": "long-upload-title",
                "preview_title": "x" * 201,
                "preview_image": (io.BytesIO(b"png"), "pic.png"),
            },
            content_type="multipart/form-data",
            follow_redirects=False,
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(os.listdir(self.upload_dir), [])
        conn = self._conn()
        count = conn.execute(
            "SELECT COUNT(*) FROM links WHERE code = ?", ("long-upload-title",)
        ).fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

    def test_delete_link_removes_unreferenced_preview_upload(self):
        filename = "preview_del_1.png"
        path = os.path.join(self.upload_dir, filename)
        with open(path, "wb") as handle:
            handle.write(b"png")

        conn = self._conn()
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, preview_image, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
            (self.user_id, "delprev", "https://example.com", filename),
        ).lastrowid
        conn.commit()
        conn.close()

        response = self.client.post(f"/delete-link/{link_id}")
        self.assertEqual(response.status_code, 200)
        self.assertFalse(os.path.exists(path))

    def test_delete_link_keeps_preview_upload_still_used_by_another_link(self):
        filename = "preview_shared.png"
        path = os.path.join(self.upload_dir, filename)
        with open(path, "wb") as handle:
            handle.write(b"png")

        conn = self._conn()
        first_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, preview_image, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
            (self.user_id, "share1", "https://example.com", filename),
        ).lastrowid
        conn.execute(
            "INSERT INTO links (user_id, code, primary_url, preview_image, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
            (self.user_id, "share2", "https://example.com", filename),
        )
        conn.commit()
        conn.close()

        response = self.client.post(f"/delete-link/{first_id}")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(os.path.exists(path))

    # --- #206: preview mode, upload handling, cleanup on every delete path ---

    def _insert_link(self, code, preview_image=None, max_clicks=None):
        conn = self._conn()
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url,"
            " behavior_rule, created_at, preview_image, max_clicks)"
            " VALUES (?, ?, ?, ?, ?, 'standard', datetime('now'), ?, ?)",
            (
                self.user_id, code, "https://example.com", "https://example.com",
                "https://example.com", preview_image, max_clicks,
            ),
        ).lastrowid
        conn.commit()
        conn.close()
        return link_id

    def _write_upload(self, filename):
        path = os.path.join(self.upload_dir, filename)
        with open(path, "wb") as handle:
            handle.write(b"png")
        return path

    def test_preview_mode_logs_no_visit_and_uses_uploads_url(self):
        filename = "preview_og_1.png"
        self._write_upload(filename)
        link_id = self._insert_link("prev206", preview_image=filename, max_clicks=1)

        with (
            patch("routes.links.detect_region") as mock_region,
            patch("routes.links.get_detailed_location") as mock_loc,
            patch("routes.links.get_isp_info") as mock_isp,
            patch("routes.links._ddos_protection_response") as mock_ddos,
        ):
            response = self.client.get("/r/prev206?preview=1")

        self.assertEqual(response.status_code, 200)
        self.assertIn(f"/uploads/{filename}".encode(), response.data)
        self.assertNotIn(b"/static/uploads/", response.data)
        mock_region.assert_not_called()
        mock_loc.assert_not_called()
        mock_isp.assert_not_called()
        mock_ddos.assert_not_called()
        conn = self._conn()
        visits = conn.execute(
            "SELECT COUNT(*) FROM visits WHERE link_id = ?", (link_id,)
        ).fetchone()[0]
        conn.close()
        self.assertEqual(visits, 0)

    def test_create_rejects_disallowed_preview_image_extension(self):
        response = self.client.post(
            "/create",
            data={
                "primary_url": "https://example.com",
                "behavior_rule": "standard",
                "code": "badext206",
                "preview_image": (io.BytesIO(b"evil"), "payload.exe"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as sess:
            flashes = [msg for _, msg in sess.get("_flashes", [])]
        self.assertTrue(any("Invalid preview image type" in msg for msg in flashes))
        conn = self._conn()
        count = conn.execute(
            "SELECT COUNT(*) FROM links WHERE code = ?", ("badext206",)
        ).fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)
        self.assertEqual(os.listdir(self.upload_dir), [])

    def test_create_saves_preview_upload_to_configured_folder(self):
        response = self.client.post(
            "/create",
            data={
                "primary_url": "https://example.com",
                "behavior_rule": "standard",
                "code": "goodimg206",
                "preview_image": (io.BytesIO(b"png"), "pic.png"),
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 302)
        conn = self._conn()
        preview_image = conn.execute(
            "SELECT preview_image FROM links WHERE code = ?", ("goodimg206",)
        ).fetchone()[0]
        conn.close()
        self.assertTrue(preview_image)
        self.assertTrue(os.path.isfile(os.path.join(self.upload_dir, preview_image)))

    def test_create_removes_upload_when_insert_fails(self):
        # Duplicate code is rejected before upload, so force the INSERT itself
        # to fail after the file is saved.
        with patch("routes.links.execute_db", side_effect=sqlite3.IntegrityError("boom")):
            response = self.client.post(
                "/create",
                data={
                    "primary_url": "https://example.com",
                    "behavior_rule": "standard",
                    "code": "orphan206",
                    "preview_image": (io.BytesIO(b"png"), "pic.png"),
                },
                content_type="multipart/form-data",
            )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(os.listdir(self.upload_dir), [])

    def test_bulk_delete_removes_unreferenced_preview_upload(self):
        filename = "preview_bulk_206.png"
        path = self._write_upload(filename)
        link_id = self._insert_link("bulk206", preview_image=filename)

        response = self.client.post(
            "/links/bulk-delete",
            data=json.dumps({"link_ids": [link_id]}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(os.path.exists(path))

    def test_update_link_clearing_preview_removes_upload(self):
        filename = "preview_upd_206.png"
        path = self._write_upload(filename)
        link_id = self._insert_link("upd206", preview_image=filename)

        response = self.client.post(
            "/update-link",
            data=json.dumps(
                {
                    "id": link_id,
                    "primary_url": "https://example.com",
                    "preview_image": "",
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(os.path.exists(path))

    def test_api_delete_removes_unreferenced_preview_upload(self):
        filename = "preview_api_206.png"
        path = self._write_upload(filename)
        self._insert_link("api206", preview_image=filename)

        raw_token = "sli_test_token_206"
        conn = self._conn()
        conn.execute(
            "INSERT INTO api_keys (user_id, name, key_prefix, key_hash)"
            " VALUES (?, ?, ?, ?)",
            (
                self.user_id, "test", raw_token[:12],
                hashlib.sha256(raw_token.encode("utf-8")).hexdigest(),
            ),
        )
        conn.commit()
        conn.close()

        response = self.client.delete(
            "/api/v1/links/api206",
            headers={"Authorization": f"Bearer {raw_token}"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(os.path.exists(path))

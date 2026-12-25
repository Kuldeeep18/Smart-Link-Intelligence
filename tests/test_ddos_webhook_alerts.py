import hashlib
import hmac
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import app as app_module
import config
import database
import webhook_alerts


class DDoSWebhookAlertsTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.test_db = os.path.join(self.tmpdir.name, "test_smart_links.db")
        self.orig_config_db = config.DATABASE
        self.orig_database_db = database.DATABASE
        self.orig_app_db = app_module.DATABASE
        self.orig_wh_key = os.environ.get("WEBHOOK_ENCRYPTION_KEY")
        os.environ["WEBHOOK_ENCRYPTION_KEY"] = "test-webhook-encryption-key-material-32bytes"

        config.DATABASE = self.test_db
        database.DATABASE = self.test_db
        app_module.DATABASE = self.test_db

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.test_db)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier) VALUES (?, ?, ?, ?)",
            ("elitepro", "elitepro@example.com", "hash", "elite_pro"),
        )
        self.elite_id = cur.lastrowid
        cur.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier) VALUES (?, ?, ?, ?)",
            ("freeuser", "free@example.com", "hash", "free"),
        )
        self.free_id = cur.lastrowid
        cur.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at) VALUES (?, ?, ?, ?)",
            (self.elite_id, "wh1", "https://example.com/wh", "2026-01-01T00:00:00"),
        )
        self.link_id = cur.lastrowid
        conn.commit()
        conn.close()

        with webhook_alerts._DEDUP_LOCK:
            webhook_alerts._DEDUP_CACHE.clear()

    def tearDown(self):
        config.DATABASE = self.orig_config_db
        database.DATABASE = self.orig_database_db
        app_module.DATABASE = self.orig_app_db
        if self.orig_wh_key is None:
            os.environ.pop("WEBHOOK_ENCRYPTION_KEY", None)
        else:
            os.environ["WEBHOOK_ENCRYPTION_KEY"] = self.orig_wh_key
        try:
            self.tmpdir.cleanup()
        except PermissionError:
            pass

    def _login(self, user_id):
        with self.client.session_transaction() as sess:
            sess[config.USER_SESSION_KEY] = user_id

    # --- SSRF validation tests ---
    def test_ssrf_accepts_public_ipv4_and_ipv6(self):
        ok4, err4, pin4 = webhook_alerts.validate_webhook_url("https://93.184.216.34/hook")
        self.assertTrue(ok4, err4)
        self.assertEqual(pin4["ips"], ["93.184.216.34"])

        ok6, err6, pin6 = webhook_alerts.validate_webhook_url("https://[2606:2800:220:1:248:1893:25c8:1946]/hook")
        self.assertTrue(ok6, err6)
        self.assertEqual(pin6["ips"], ["2606:2800:220:1:248:1893:25c8:1946"])

    def test_ssrf_blocks_dangerous_urls(self):
        blocked_urls = [
            "http://localhost/hook",
            "https://sub.localhost/hook",
            "http://127.0.0.1/hook",
            "http://10.0.0.1/hook",
            "http://192.168.1.1/hook",
            "http://172.16.0.1/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/hook",
            "http://[fc00::1]/hook",
            "http://metadata.google.internal/computeMetadata/v1/",
            "https://user:pass@93.184.216.34/hook",
            "ftp://93.184.216.34/hook",
        ]
        for url in blocked_urls:
            ok, err, _ = webhook_alerts.validate_webhook_url(url)
            self.assertFalse(ok, f"Expected URL to be blocked: {url}")
            self.assertIsNotNone(err)

    def test_ssrf_blocks_private_and_mixed_dns(self):
        ok_priv, _, _ = webhook_alerts.validate_webhook_url(
            "https://evil.example.com/hook",
            resolver=lambda h, p: ["10.0.0.5"],
        )
        self.assertFalse(ok_priv)

        ok_mix, _, _ = webhook_alerts.validate_webhook_url(
            "https://mixed.example.com/hook",
            resolver=lambda h, p: ["93.184.216.34", "192.168.1.10"],
        )
        self.assertFalse(ok_mix)

    def test_redirect_to_internal_host_is_blocked(self):
        calls = []

        def fake_sender(pinned, headers, body):
            calls.append(pinned["hostname"])
            return 302, "http://127.0.0.1/internal"

        delivered = webhook_alerts.deliver_webhook(
            "https://hooks.example.com/ddos",
            "mysecret",
            "ddos.link_auto_disabled",
            {"link_id": "1"},
            resolver=lambda h, p: ["93.184.216.34"],
            sender=fake_sender,
        )
        self.assertFalse(delivered)
        self.assertEqual(calls, ["hooks.example.com"])

    # --- HMAC signing tests ---
    def test_hmac_signature_verification(self):
        secret = "super-secret-value"
        raw_body, ts = webhook_alerts.build_webhook_payload(
            "ddos.link_auto_disabled",
            {"link_id": "42", "short_code": "abc"},
            timestamp="2026-01-01T00:00:00+00:00",
        )
        sig = webhook_alerts.sign_webhook_payload(secret, ts, raw_body)
        expected = "sha256=" + hmac.new(
            secret.encode("utf-8"),
            f"{ts}.{raw_body}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(sig, expected)

        tampered_sig = webhook_alerts.sign_webhook_payload(secret, ts, raw_body + " ")
        self.assertNotEqual(sig, tampered_sig)

    # --- Database & encryption tests ---
    def test_secret_encrypted_and_not_exposed(self):
        with self.flask_app.app_context():
            database.save_user_webhook_config(
                self.elite_id,
                url="https://93.184.216.34/hook",
                enabled=True,
                secret="plain-secret-123",
            )
            cfg = database.get_user_webhook_config(self.elite_id)
            self.assertEqual(cfg["url"], "https://93.184.216.34/hook")
            self.assertTrue(cfg["enabled"])
            self.assertTrue(cfg["has_secret"])
            self.assertNotIn("secret", cfg)

            raw_row = database.query_db(
                "SELECT ddos_webhook_secret FROM users WHERE id = ?",
                [self.elite_id],
                one=True,
            )
            self.assertNotEqual(raw_row["ddos_webhook_secret"], "plain-secret-123")
            self.assertTrue(raw_row["ddos_webhook_secret"].startswith("v1:"))

            delivery = database.get_user_webhook_delivery_config(self.elite_id)
            self.assertEqual(delivery["secret"], "plain-secret-123")

    # --- Authorization & Settings API tests ---
    def test_webhook_api_authorization_and_lifecycle(self):
        # Unauthenticated
        r_unauth = self.client.get("/settings/webhook")
        self.assertEqual(r_unauth.status_code, 401)

        # Free user rejected
        self._login(self.free_id)
        r_free = self.client.get("/settings/webhook")
        self.assertEqual(r_free.status_code, 403)
        r_free_post = self.client.post("/settings/webhook", json={"url": "https://93.184.216.34/h", "enabled": True})
        self.assertEqual(r_free_post.status_code, 403)

        # Elite Pro user allowed
        self._login(self.elite_id)
        r_bad = self.client.post("/settings/webhook", json={"url": "http://127.0.0.1/h", "enabled": True})
        self.assertEqual(r_bad.status_code, 400)

        # Malformed JSON body / non-string URL return 400
        r_list = self.client.post("/settings/webhook", json=["not-a-dict"])
        self.assertEqual(r_list.status_code, 400)
        r_int_url = self.client.post("/settings/webhook", json={"url": 12345, "enabled": False})
        self.assertEqual(r_int_url.status_code, 400)

        # Cannot enable without a signing secret
        r_no_sec = self.client.post("/settings/webhook", json={"url": "https://93.184.216.34/hook", "enabled": True})
        self.assertEqual(r_no_sec.status_code, 400)

        r_sec = self.client.post("/settings/webhook/secret")
        self.assertEqual(r_sec.status_code, 200)
        self.assertIn("secret", r_sec.get_json())

        r_save = self.client.post("/settings/webhook", json={"url": "https://93.184.216.34/hook", "enabled": True})
        self.assertEqual(r_save.status_code, 200)
        self.assertTrue(r_save.get_json()["webhook"]["enabled"])

        r_get = self.client.get("/settings/webhook")
        self.assertEqual(r_get.status_code, 200)
        self.assertNotIn("secret", r_get.get_json()["webhook"])
        self.assertTrue(r_get.get_json()["webhook"]["has_secret"])

        r_del = self.client.delete("/settings/webhook")
        self.assertEqual(r_del.status_code, 200)
        self.assertFalse(r_del.get_json()["webhook"]["enabled"])

    # --- DDoS integration tests ---
    def test_ddos_apply_protection_enqueues_webhook_and_dedups(self):
        ddos = self.flask_app.extensions["ddos"]
        with self.flask_app.app_context():
            database.save_user_webhook_config(
                self.elite_id,
                url="https://93.184.216.34/hook",
                enabled=True,
                secret="secret-xyz",
            )
            with patch("webhook_alerts._EXECUTOR.submit") as mock_submit:
                ddos.apply_protection(self.link_id, 3)
                self.assertEqual(mock_submit.call_count, 1)
                self.assertEqual(mock_submit.call_args.args[3], "ddos.protection_escalated")

                # Duplicate escalation within dedup window does not re-enqueue
                ddos.apply_protection(self.link_id, 3)
                self.assertEqual(mock_submit.call_count, 1)

                # Auto-disable (level 5) dispatches distinct event
                ddos.apply_protection(self.link_id, 5)
                self.assertEqual(mock_submit.call_count, 2)
                self.assertEqual(mock_submit.call_args.args[3], "ddos.link_auto_disabled")

    def test_disabled_webhook_does_not_dispatch(self):
        ddos = self.flask_app.extensions["ddos"]
        with self.flask_app.app_context():
            database.save_user_webhook_config(
                self.elite_id,
                url="https://93.184.216.34/hook",
                enabled=False,
                secret="secret-xyz",
            )
            with patch("webhook_alerts._EXECUTOR.submit") as mock_submit:
                ddos.apply_protection(self.link_id, 5)
                mock_submit.assert_not_called()

    def test_encryption_fails_closed_without_real_secret_and_rejects_plaintext(self):
        with patch.dict(os.environ, {"WEBHOOK_ENCRYPTION_KEY": "", "FLASK_SECRET": ""}):
            with self.assertRaises(RuntimeError):
                webhook_alerts.encrypt_webhook_secret("some-secret")
        self.assertEqual(webhook_alerts.decrypt_webhook_secret("unprefixed-plaintext"), "")

    def test_ssrf_blocks_special_ports_and_transition_ipv6(self):
        for url in (
            "https://93.184.216.34:0/hook",
            "https://93.184.216.34:8443/hook",
            "https://[64:ff9b::93.184.216.34]/hook",
            "https://[2002:5db8:d822::1]/hook",
            "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/hook",
        ):
            ok, _, _ = webhook_alerts.validate_webhook_url(url)
            self.assertFalse(ok, f"Expected URL to be blocked: {url}")

    def test_https_to_http_redirect_downgrade_blocked(self):
        calls = []

        def fake_sender(pinned, headers, body):
            calls.append(pinned["scheme"])
            return 302, "http://93.184.216.34/downgraded"

        ok = webhook_alerts.deliver_webhook(
            "https://93.184.216.34/hook",
            "secret",
            "ddos.link_auto_disabled",
            {"link_id": "1"},
            sender=fake_sender,
        )
        self.assertFalse(ok)
        self.assertEqual(calls, ["https"])

    def test_send_pinned_request_uses_pinned_ip_sni_and_bracketed_ipv6_host(self):
        from unittest.mock import MagicMock

        mock_sock = MagicMock()
        mock_tls_sock = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.getheader.return_value = None

        pinned = {
            "scheme": "https",
            "hostname": "2606:2800:220:1:248:1893:25c8:1946",
            "port": 443,
            "path": "/hook",
            "ips": ["2606:2800:220:1:248:1893:25c8:1946"],
        }
        with (
            patch("webhook_alerts.socket.create_connection", return_value=mock_sock) as mock_conn,
            patch("webhook_alerts.ssl.create_default_context") as mock_ssl_ctx,
            patch.object(webhook_alerts._PinnedHTTPSConnection, "request") as mock_req,
            patch.object(webhook_alerts._PinnedHTTPSConnection, "getresponse", return_value=mock_resp),
        ):
            mock_ssl_ctx.return_value.wrap_socket.return_value = mock_tls_sock
            conn = webhook_alerts._PinnedHTTPSConnection(
                pinned["ips"][0], pinned["hostname"], pinned["port"], timeout=5.0
            )
            conn.connect()
            mock_conn.assert_called_once()
            self.assertEqual(
                mock_conn.call_args.args[0],
                ("2606:2800:220:1:248:1893:25c8:1946", 443),
            )
            mock_ssl_ctx.return_value.wrap_socket.assert_called_once_with(
                mock_sock, server_hostname="2606:2800:220:1:248:1893:25c8:1946"
            )

            status, location = webhook_alerts._send_pinned_request(
                pinned, {"Content-Type": "application/json"}, b"{}"
            )
            self.assertEqual(status, 200)
            self.assertIsNone(location)
            mock_resp.read.assert_called_once_with(webhook_alerts.WEBHOOK_MAX_RESPONSE_BYTES)
            sent_headers = mock_req.call_args.kwargs["headers"]
            self.assertEqual(sent_headers["Host"], "[2606:2800:220:1:248:1893:25c8:1946]")


if __name__ == "__main__":
    unittest.main()

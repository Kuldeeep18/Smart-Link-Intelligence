"""Tests for SSRF-validated, HMAC-signed Elite Pro DDoS webhook alerts (#97)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import sqlite3
import ssl
import tempfile
import unittest
from datetime import timedelta
from unittest.mock import MagicMock, patch

import admin_panel
import app as app_module
import config
import database
import ddos_protection
import webhook_alerts
from utils import utcnow


def _public_addrinfo(host, port, *args, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 443))]


class WebhookEncryptionTests(unittest.TestCase):
    def test_encryption_fails_closed_without_real_key(self):
        with patch.dict(os.environ, {"WEBHOOK_ENCRYPTION_KEY": "", "FLASK_SECRET": ""}, clear=False):
            self.assertFalse(webhook_alerts.is_webhook_encryption_configured())
            with self.assertRaises(webhook_alerts.WebhookEncryptionKeyError):
                webhook_alerts.encrypt_webhook_secret("my-super-secret-value-123")

        with patch.dict(
            os.environ,
            {"WEBHOOK_ENCRYPTION_KEY": "", "FLASK_SECRET": config.DEFAULT_FLASK_SECRET},
            clear=False,
        ):
            self.assertFalse(webhook_alerts.is_webhook_encryption_configured())
            with self.assertRaises(webhook_alerts.WebhookEncryptionKeyError):
                webhook_alerts.encrypt_webhook_secret("my-super-secret-value-123")

    def test_subkeys_are_separated_and_plaintext_rejected(self):
        master = hashlib.sha256(b"unit-test-master-key").digest()
        enc_key, mac_key = webhook_alerts._derive_subkeys(master)
        self.assertNotEqual(enc_key, mac_key)

        with patch.dict(os.environ, {"WEBHOOK_ENCRYPTION_KEY": "strong-test-key"}, clear=False):
            token = webhook_alerts.encrypt_webhook_secret("whsec_example_secret_123456")
            self.assertTrue(token.startswith(webhook_alerts.ENVELOPE_PREFIX))
            self.assertNotIn("whsec_example_secret", token)
            self.assertEqual(
                webhook_alerts.decrypt_webhook_secret(token),
                "whsec_example_secret_123456",
            )

            # Tamper with ciphertext / tag bytes
            corrupted = token[:-2] + ("AA" if token[-2:] != "AA" else "BB")
            with self.assertRaises(ValueError):
                webhook_alerts.decrypt_webhook_secret(corrupted)

            # Reject unprefixed plaintext silently stored in DB
            with self.assertRaises(ValueError):
                webhook_alerts.decrypt_webhook_secret("whsec_plaintext_secret")


class WebhookSSRFAndDeliveryTests(unittest.TestCase):
    def test_allows_public_http_and_https_urls(self):
        with patch("webhook_alerts.socket.getaddrinfo", side_effect=_public_addrinfo):
            url, ips = webhook_alerts.validate_webhook_url("https://hooks.example.com/ddos")
            self.assertEqual(url, "https://hooks.example.com/ddos")
            self.assertEqual(ips, ["93.184.216.34"])

            url_http, ips_http = webhook_alerts.validate_webhook_url("http://hooks.example.com:80/ddos")
            self.assertEqual(url_http, "http://hooks.example.com/ddos")
            self.assertEqual(ips_http, ["93.184.216.34"])

        ip_url, literal_ips = webhook_alerts.validate_webhook_url("https://93.184.216.34/hook")
        self.assertEqual(ip_url, "https://93.184.216.34/hook")
        self.assertEqual(literal_ips, ["93.184.216.34"])

        ipv6_url, ipv6_ips = webhook_alerts.validate_webhook_url(
            "https://[2606:2800:220:1:248:1893:25c8:1946]/hook"
        )
        self.assertEqual(ipv6_url, "https://[2606:2800:220:1:248:1893:25c8:1946]/hook")
        self.assertEqual(ipv6_ips, ["2606:2800:220:1:248:1893:25c8:1946"])

    def test_rejects_bad_schemes_ports_creds_and_non_public_ips(self):
        bad_urls = [
            "",
            "ftp://example.com/hook",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pass@example.com/hook",
            "https://example.com:0/hook",
            "http://example.com:0/hook",
            "https://example.com:8080/hook",
            "http://example.com:22/hook",
            "https://localhost/hook",
            "https://api.local/hook",
            "https://service.internal/hook",
            "https://127.0.0.1/hook",
            "https://10.0.0.1/hook",
            "https://172.16.5.4/hook",
            "https://192.168.1.10/hook",
            "http://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/hook",
            "https://198.18.0.1/hook",
            "https://[::1]/hook",
            "https://[fe80::1]/hook",
            "https://[fc00::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[64:ff9b::127.0.0.1]/hook",
            "https://[64:ff9b:1::1]/hook",
            "https://[2002:7f00:1::]/hook",
            "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/hook",
            "https://example.com/\r\nX-Injected: 1",
        ]
        for bad in bad_urls:
            with self.subTest(url=bad):
                with self.assertRaises(webhook_alerts.WebhookValidationError):
                    webhook_alerts.validate_webhook_url(bad, resolve_dns=False)

    def test_rejects_mixed_public_and_private_dns_results(self):
        mixed = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
        ]
        with patch("webhook_alerts.socket.getaddrinfo", return_value=mixed):
            with self.assertRaises(webhook_alerts.WebhookValidationError):
                webhook_alerts.validate_webhook_url("https://rebind.example.com/hook")

    def test_format_host_header_brackets_ipv6(self):
        self.assertEqual(
            webhook_alerts._format_host_header("2606:2800:220:1:248:1893:25c8:1946", 443, "https"),
            "[2606:2800:220:1:248:1893:25c8:1946]",
        )
        self.assertEqual(
            webhook_alerts._format_host_header("2606:2800:220:1:248:1893:25c8:1946", 80, "https"),
            "[2606:2800:220:1:248:1893:25c8:1946]:80",
        )
        self.assertEqual(
            webhook_alerts._format_host_header("hooks.example.com", 443, "https"),
            "hooks.example.com",
        )

    def test_pinned_https_connection_uses_pinned_ip_and_hostname_sni(self):
        raw_sock = MagicMock()
        tls_sock = MagicMock()
        fake_ctx = MagicMock()
        fake_ctx.wrap_socket.return_value = tls_sock

        conn = webhook_alerts._PinnedHTTPSConnection(
            pinned_ip="93.184.216.34",
            original_hostname="hooks.example.com",
            port=443,
            timeout=3.0,
            context=fake_ctx,
        )
        with patch("webhook_alerts.socket.create_connection", return_value=raw_sock) as mock_conn:
            conn.connect()

        mock_conn.assert_called_once_with(("93.184.216.34", 443), 3.0, None)
        fake_ctx.wrap_socket.assert_called_once_with(
            raw_sock, server_hostname="hooks.example.com"
        )
        self.assertIs(conn.sock, tls_sock)

    def test_send_pinned_request_bounds_read_and_brackets_ipv6_host(self):
        fake_resp = MagicMock()
        fake_resp.status = 200
        fake_resp.getheader.return_value = None
        fake_resp.read.return_value = b"ok"

        fake_conn = MagicMock()
        fake_conn.getresponse.return_value = fake_resp

        with patch("webhook_alerts._PinnedHTTPSConnection", return_value=fake_conn) as mock_cls:
            status, location, body = webhook_alerts._send_pinned_request(
                "https://[2606:2800:220:1:248:1893:25c8:1946]:80/hook",
                "2606:2800:220:1:248:1893:25c8:1946",
                b'{"a":1}',
                {"Content-Type": "application/json"},
                timeout=2.0,
            )

        self.assertEqual((status, location, body), (200, None, b"ok"))
        mock_cls.assert_called_once()
        sent_headers = {call.args[0]: call.args[1] for call in fake_conn.putheader.call_args_list}
        self.assertEqual(sent_headers["Host"], "[2606:2800:220:1:248:1893:25c8:1946]:80")
        fake_resp.read.assert_called_once_with(webhook_alerts.MAX_RESPONSE_BYTES)
        fake_conn.close.assert_called_once()

    def test_deliver_signs_payload_and_retries_transient_503(self):
        captured = {}

        def fake_send(url, pinned_ip, body, headers, timeout):
            captured["body"] = body
            captured["headers"] = headers
            if "seen" not in captured:
                captured["seen"] = True
                return 503, None, b"retry"
            return 204, None, b""

        with (
            patch("webhook_alerts.socket.getaddrinfo", side_effect=_public_addrinfo),
            patch("webhook_alerts._send_pinned_request", side_effect=fake_send),
        ):
            result = webhook_alerts.deliver_webhook_event(
                "https://hooks.example.com/ddos",
                "secret-value-123456",
                "ddos.link_disabled",
                {"link_code": "abc123"},
                max_retries=1,
                sleep_fn=lambda _s: None,
            )

        self.assertTrue(result["ok"])
        self.assertEqual(result["status_code"], 204)
        self.assertEqual(result["attempts"], 2)
        expected_sig = "sha256=" + hmac.new(
            b"secret-value-123456",
            captured["headers"]["X-SLI-Timestamp"].encode("utf-8") + b"." + captured["body"],
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(captured["headers"]["X-SLI-Signature"], expected_sig)

    def test_deliver_blocks_https_to_http_downgrade_and_does_not_retry_tls_error(self):
        with (
            patch("webhook_alerts.socket.getaddrinfo", side_effect=_public_addrinfo),
            patch(
                "webhook_alerts._send_pinned_request",
                return_value=(302, "http://hooks.example.com/insecure", b""),
            ) as mock_send,
        ):
            result = webhook_alerts.deliver_webhook_event(
                "https://hooks.example.com/ddos",
                "secret-value-123456",
                "ddos.link_disabled",
                {"link_code": "abc"},
                max_retries=2,
                sleep_fn=lambda _s: None,
            )
        self.assertFalse(result["ok"])
        self.assertIn("downgrade", result["error"].lower())
        self.assertEqual(result["attempts"], 1)
        self.assertEqual(mock_send.call_count, 1)

        with (
            patch("webhook_alerts.socket.getaddrinfo", side_effect=_public_addrinfo),
            patch(
                "webhook_alerts._send_pinned_request",
                side_effect=ssl.SSLCertVerificationError("bad cert"),
            ) as mock_ssl,
        ):
            tls_result = webhook_alerts.deliver_webhook_event(
                "https://hooks.example.com/ddos",
                "secret-value-123456",
                "ddos.link_disabled",
                {"link_code": "abc"},
                max_retries=2,
                sleep_fn=lambda _s: None,
            )
        self.assertFalse(tls_result["ok"])
        self.assertEqual(tls_result["attempts"], 1)
        self.assertEqual(mock_ssl.call_count, 1)

    def test_dedup_cache_cooldown_and_max_size(self):
        with webhook_alerts._DEDUP_LOCK:
            webhook_alerts._DEDUP_CACHE.clear()
        self.assertTrue(webhook_alerts._should_dispatch_dedup((1, "ddos.link_disabled"), now=100.0))
        self.assertFalse(webhook_alerts._should_dispatch_dedup((1, "ddos.link_disabled"), now=120.0))
        self.assertTrue(webhook_alerts._should_dispatch_dedup((1, "ddos.link_disabled"), now=161.0))

        for i in range(webhook_alerts.MAX_DEDUP_ENTRIES + 50):
            webhook_alerts._should_dispatch_dedup((i + 10, "ddos.test"), now=200.0)
        with webhook_alerts._DEDUP_LOCK:
            self.assertLessEqual(len(webhook_alerts._DEDUP_CACHE), webhook_alerts.MAX_DEDUP_ENTRIES)
            webhook_alerts._DEDUP_CACHE.clear()


class WebhookApiAndIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "webhooks.db")
        for mod in (database, admin_panel, config, app_module):
            patcher = patch.object(mod, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        env_patch = patch.dict(
            os.environ,
            {"WEBHOOK_ENCRYPTION_KEY": "integration-test-webhook-key"},
            clear=False,
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)

        dns_patch = patch("webhook_alerts.socket.getaddrinfo", side_effect=_public_addrinfo)
        dns_patch.start()
        self.addCleanup(dns_patch.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        self.free_id = conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier, is_premium) "
            "VALUES ('freeuser', 'free@example.com', 'hash', 'free', 0)"
        ).lastrowid
        self.pro_id = conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier, is_premium, premium_expires_at) "
            "VALUES ('prouser', 'pro@example.com', 'hash', 'elite_pro', 1, ?)",
            ((utcnow() + timedelta(days=30)).isoformat(),),
        ).lastrowid
        self.pro_link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at) "
            "VALUES (?, 'whlink', 'https://example.com', datetime('now'))",
            (self.pro_id,),
        ).lastrowid
        conn.commit()
        conn.close()

    def _login(self, user_id):
        with self.client.session_transaction() as sess:
            sess[config.USER_SESSION_KEY] = user_id

    def test_webhook_api_authorization_validation_and_lifecycle(self):
        # Unauthenticated -> 401 JSON
        self.assertEqual(self.client.get("/settings/webhook").status_code, 401)
        self.assertEqual(self.client.put("/settings/webhook", json={}).status_code, 401)
        self.assertEqual(self.client.delete("/settings/webhook").status_code, 401)
        self.assertEqual(self.client.post("/settings/webhook/test").status_code, 401)

        # Free user -> 403 on read/write/test
        self._login(self.free_id)
        self.assertEqual(self.client.get("/settings/webhook").status_code, 403)
        self.assertEqual(self.client.put("/settings/webhook", json={"url": "https://example.com"}).status_code, 403)
        self.assertEqual(self.client.post("/settings/webhook/test").status_code, 403)
        free_settings = self.client.get("/settings").get_data(as_text=True)
        self.assertIn("Upgrade to Elite Pro", free_settings)

        # Elite Pro validation checks
        self._login(self.pro_id)
        self.assertEqual(
            self.client.put("/settings/webhook", data="[]", content_type="application/json").status_code,
            400,
        )
        self.assertEqual(
            self.client.put("/settings/webhook", json={"url": 123, "enabled": False}).status_code,
            400,
        )
        self.assertEqual(
            self.client.put(
                "/settings/webhook",
                json={"url": "https://hooks.example.com/ddos", "enabled": True},
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.put(
                "/settings/webhook",
                json={
                    "url": "https://127.0.0.1/internal",
                    "enabled": True,
                    "secret": "whsec_valid_secret_12345",
                },
            ).status_code,
            400,
        )

        # Fail closed (503) when encryption key is unset
        with patch.dict(os.environ, {"WEBHOOK_ENCRYPTION_KEY": "", "FLASK_SECRET": ""}, clear=False):
            missing_key_resp = self.client.put(
                "/settings/webhook",
                json={
                    "url": "https://hooks.example.com/ddos",
                    "enabled": True,
                    "secret": "whsec_valid_secret_12345",
                },
            )
            self.assertEqual(missing_key_resp.status_code, 503)

        # Save valid config
        save_resp = self.client.put(
            "/settings/webhook",
            json={
                "url": "https://hooks.example.com/ddos",
                "enabled": True,
                "secret": "whsec_valid_secret_12345",
            },
        )
        self.assertEqual(save_resp.status_code, 200)
        saved_body = save_resp.get_json()
        self.assertTrue(saved_body["webhook"]["has_secret"])
        self.assertNotIn("whsec_valid_secret_12345", json.dumps(saved_body))

        # GET never exposes secret
        get_resp = self.client.get("/settings/webhook")
        self.assertEqual(get_resp.status_code, 200)
        get_json = get_resp.get_json()
        self.assertTrue(get_json["webhook"]["enabled"])
        self.assertTrue(get_json["webhook"]["has_secret"])
        self.assertNotIn("whsec_valid_secret_12345", json.dumps(get_json))

        # Stored DB value is encrypted envelope, never plaintext
        conn = sqlite3.connect(self.db_path)
        stored_secret = conn.execute(
            "SELECT ddos_webhook_secret_enc FROM users WHERE id = ?",
            (self.pro_id,),
        ).fetchone()[0]
        conn.close()
        self.assertTrue(stored_secret.startswith(webhook_alerts.ENVELOPE_PREFIX))
        self.assertNotIn("whsec_valid_secret_12345", stored_secret)

        # Test endpoint invokes deliver_webhook_event
        with patch(
            "routes.user.deliver_webhook_event",
            return_value={"ok": True, "status_code": 200, "attempts": 1, "error": None, "delivery_id": "d1"},
        ) as mock_deliver:
            test_resp = self.client.post("/settings/webhook/test")
        self.assertEqual(test_resp.status_code, 200)
        mock_deliver.assert_called_once()

        # Settings HTML renders card for Elite Pro without leaking secret
        pro_settings = self.client.get("/settings").get_data(as_text=True)
        self.assertIn("ddosWebhookForm", pro_settings)
        self.assertIn("Secret configured", pro_settings)
        self.assertNotIn("whsec_valid_secret_12345", pro_settings)

        # DELETE removes URL and secret
        del_resp = self.client.delete("/settings/webhook")
        self.assertEqual(del_resp.status_code, 200)
        self.assertFalse(del_resp.get_json()["webhook"]["has_secret"])
        self.assertFalse(del_resp.get_json()["webhook"]["enabled"])

    def test_ddos_apply_protection_enqueues_webhook_and_logs_errors(self):
        secret_enc = webhook_alerts.encrypt_webhook_secret("whsec_integration_secret_99")
        with self.flask_app.app_context():
            database.save_user_webhook_config(
                self.pro_id,
                url="https://hooks.example.com/ddos",
                enabled=True,
                secret_enc=secret_enc,
            )
            ddos = self.flask_app.extensions["ddos"]

            with patch("webhook_alerts.enqueue_ddos_webhook", return_value=True) as mock_enqueue:
                action = ddos.apply_protection(self.pro_link_id, 5)
            self.assertEqual(action, "link_disabled")
            mock_enqueue.assert_called_once()
            self.assertEqual(mock_enqueue.call_args.kwargs["event_type"], "ddos.link_disabled")

            # Disabled webhook does not enqueue
            database.save_user_webhook_config(
                self.pro_id,
                url="https://hooks.example.com/ddos",
                enabled=False,
            )
            with patch("webhook_alerts.enqueue_ddos_webhook") as mock_disabled:
                ddos.apply_protection(self.pro_link_id, 4)
            mock_disabled.assert_not_called()

            # Exceptions inside _notify_ddos_webhook are logged (never silently swallowed)
            database.save_user_webhook_config(
                self.pro_id,
                url="https://hooks.example.com/ddos",
                enabled=True,
            )
            with (
                patch("webhook_alerts.enqueue_ddos_webhook", side_effect=RuntimeError("boom")),
                self.assertLogs(ddos_protection.logger, level="WARNING") as cm,
            ):
                ddos.apply_protection(self.pro_link_id, 3)
            self.assertTrue(any("Failed to enqueue DDoS webhook" in line for line in cm.output))


if __name__ == "__main__":
    unittest.main()

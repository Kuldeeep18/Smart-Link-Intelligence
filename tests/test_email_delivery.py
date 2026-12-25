"""Unit tests for SMTP delivery hardening in utils.send_email (issue #128)."""

import os
import smtplib
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import utils

SMTP_ENV = {
    "EMAIL_USER": "sender@example.com",
    "EMAIL_PASS": "app-password",
}


class SendEmailTests(unittest.TestCase):
    def _send(self, env=None, **kwargs):
        environment = SMTP_ENV if env is None else env
        with patch.dict(os.environ, environment, clear=True), patch("utils.smtplib.SMTP") as smtp:
            server = smtp.return_value.__enter__.return_value
            with self.assertLogs("utils", level="DEBUG") as logs:
                result = utils.send_email("to@example.com", "Subject", "<p>Body</p>", **kwargs)
        return result, smtp, server, logs.output

    def test_defaults_forward_timeout_and_send_message(self):
        result, smtp, server, logs = self._send()

        self.assertTrue(result)
        smtp.assert_called_once_with("smtp.gmail.com", 587, timeout=10)
        server.starttls.assert_called_once_with()
        server.login.assert_called_once_with("sender@example.com", "app-password")
        server.send_message.assert_called_once()
        self.assertNotIn("app-password", "\n".join(logs))

    def test_custom_host_port_and_timeout_are_used(self):
        env = {
            **SMTP_ENV,
            "SMTP_HOST": "  mail.example.test  ",
            "SMTP_PORT": "2525",
            "SMTP_TIMEOUT": "3",
        }

        result, smtp, server, _logs = self._send(env=env)

        self.assertTrue(result)
        smtp.assert_called_once_with("mail.example.test", 2525, timeout=3)
        server.send_message.assert_called_once()

    def test_invalid_smtp_settings_fall_back_to_defaults(self):
        for env_overrides in (
            {"SMTP_HOST": "   ", "SMTP_PORT": "not-a-port", "SMTP_TIMEOUT": "bad"},
            {"SMTP_PORT": "0", "SMTP_TIMEOUT": "0"},
            {"SMTP_PORT": "70000", "SMTP_TIMEOUT": "-5"},
        ):
            with self.subTest(env_overrides=env_overrides):
                result, smtp, server, _logs = self._send(env={**SMTP_ENV, **env_overrides})

                self.assertTrue(result)
                smtp.assert_called_once_with("smtp.gmail.com", 587, timeout=10)
                server.send_message.assert_called_once()

    def test_mock_mode_without_credentials_returns_true_and_skips_smtp(self):
        with patch.dict(os.environ, {}, clear=True), patch("utils.smtplib.SMTP") as smtp:
            with self.assertLogs("utils", level="DEBUG") as logs:
                result = utils.send_email("to@example.com", "Subject", "<p>Body</p>")

        self.assertTrue(result)
        smtp.assert_not_called()
        self.assertTrue(any("mock mode" in line.lower() for line in logs.output))

    def test_mock_mode_never_logs_email_body_or_reset_token(self):
        with (
            patch.dict(os.environ, {"EMAIL_USER": "", "EMAIL_PASS": ""}, clear=True),
            patch("utils.smtplib.SMTP") as smtp,
            self.assertLogs("utils", level="DEBUG") as logs,
        ):
            result = utils.send_email(
                "to@example.com",
                "Subject",
                "<p>reset-token-secret</p>",
                mock_full_content=True,
            )

        self.assertTrue(result)
        smtp.assert_not_called()
        output = "\n".join(logs.output)
        self.assertNotIn("reset-token-secret", output)
        self.assertNotIn("mock_full_content", output)
        self.assertIn("Mock email not sent", output)

    def test_authentication_error_returns_false(self):
        with (
            patch.dict(os.environ, SMTP_ENV, clear=True),
            patch("utils.smtplib.SMTP") as smtp,
            self.assertLogs("utils", level="ERROR") as logs,
        ):
            server = smtp.return_value.__enter__.return_value
            server.login.side_effect = smtplib.SMTPAuthenticationError(535, b"bad credentials")
            result = utils.send_email("to@example.com", "Subject", "<p>Body</p>")

        self.assertFalse(result)
        self.assertNotIn("app-password", "\n".join(logs.output))

    def test_generic_smtp_failure_returns_false(self):
        with (
            patch.dict(os.environ, SMTP_ENV, clear=True),
            patch("utils.smtplib.SMTP") as smtp,
            self.assertLogs("utils", level="ERROR") as logs,
        ):
            smtp.side_effect = OSError("network unreachable")
            result = utils.send_email("to@example.com", "Subject", "<p>Body</p>")

        self.assertFalse(result)
        self.assertIn("OSError", "\n".join(logs.output))
        self.assertNotIn("app-password", "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()

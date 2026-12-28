import hashlib
import os
import tempfile
import unittest

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

import admin_panel
import app as app_module
import config
import database
from chatbot import ChatBot


class ChatbotTests(unittest.TestCase):
    def setUp(self):
        self.bot = ChatBot()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test.db")
        self.orig_dbs = (config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE)
        config.DATABASE = self.db_path
        database.DATABASE = self.db_path
        app_module.DATABASE = self.db_path
        admin_panel.DATABASE = self.db_path

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

    def tearDown(self):
        config.DATABASE, database.DATABASE, app_module.DATABASE, admin_panel.DATABASE = self.orig_dbs
        self.tmpdir.cleanup()

    def test_word_boundary_matching_avoids_false_positives(self):
        # Must not match "hi" inside "Which" or "something"
        resp_plan = self.bot.get_response("Which plan should I choose?")
        self.assertNotIn("Hello!", resp_plan)

        resp_unrelated = self.bot.get_response("something unrelated xyz")
        self.assertIn("I'm not sure I understand that", resp_unrelated)

        # Must not match "api" inside "rapid"
        resp_rapid = self.bot.get_response("Is there a rapid click limit?")
        self.assertNotIn("REST API", resp_rapid)

        # Must not match "ads" inside "downloads"
        resp_downloads = self.bot.get_response("My downloads are slow")
        self.assertNotIn("monetization", resp_downloads.lower())

    def test_punctuation_patterns_match_widget_quick_questions(self):
        # Quick questions in chat_widget.html end with "?", so they must still match.
        prompts = {
            "What is Smart Link Intelligence?": "product_info",
            "How does it work?": "how_it_works",
            "What are the features?": "features",
            "Is it free?": "pricing_free",
            "Is it secure?": "security",
        }
        for prompt, tag in prompts.items():
            responses = next(i["responses"] for i in self.bot.intents if i["tag"] == tag)
            self.assertIn(self.bot.get_response(prompt), responses, msg=prompt)

    def test_free_plan_limits_match_config(self):
        resp = self.bot.get_response("how many links can I create on the free plan")
        self.assertIn("10", resp)
        self.assertIn("35", resp)
        self.assertIn("Elite Pro User", resp)

    def test_new_intents_respond_accurately(self):
        self.assertIn("Settings", self.bot.get_response("How do I delete my account?"))
        self.assertIn("7 days", self.bot.get_response("What happens when my link expires?"))
        self.assertIn("dashboard", self.bot.get_response("How do I edit a link?").lower())
        self.assertIn("Show QR", self.bot.get_response("How do I generate a QR code?"))
        self.assertIn("not available yet", self.bot.get_response("I forgot my password").lower())

    def test_chat_endpoint_validates_payload(self):
        for payload in ({"message": 123}, {"message": "   "}, {}, None):
            resp = self.client.post("/chat", json=payload)
            self.assertEqual(resp.status_code, 400)

        ok_resp = self.client.post("/chat", json={"message": "Is it free? " + ("x" * 600)})
        self.assertEqual(ok_resp.status_code, 200)
        self.assertIn("response", ok_resp.get_json())

    def test_chat_malformed_json_and_non_dict_payloads_return_400(self):
        bad_raw_payloads = [
            "{bad json",
            "[]",
            '["hi"]',
            '"hello"',
            "123",
            "true",
            "null",
        ]
        for raw in bad_raw_payloads:
            resp = self.client.post(
                "/chat",
                data=raw,
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 400, msg=f"Failed for payload: {raw}")
            self.assertIn("error", resp.get_json())

    def test_chat_message_length_and_whitespace_edges(self):
        for msg in ("", "   ", "\n\t  ", "a" * 1001):
            resp = self.client.post("/chat", json={"message": msg})
            self.assertEqual(resp.status_code, 400, msg=f"Failed for len={len(msg)}")
            self.assertIn("error", resp.get_json())

        boundary_resp = self.client.post("/chat", json={"message": "  " + ("x" * 998) + "  "})
        self.assertEqual(boundary_resp.status_code, 200)
        self.assertIn("response", boundary_resp.get_json())


if __name__ == "__main__":
    unittest.main()

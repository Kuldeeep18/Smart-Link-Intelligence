import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]


class DashboardResetRegressionTests(unittest.TestCase):
    def test_reset_has_one_authoritative_event_handler(self):
        index = (REPO_ROOT / "templates" / "index.html").read_text(encoding="utf-8")
        main = (REPO_ROOT / "static" / "js" / "main.js").read_text(encoding="utf-8")
        link_management = (
            REPO_ROOT / "static" / "js" / "link_management.js"
        ).read_text(encoding="utf-8")

        self.assertNotIn("onclick=\"resetForm()\"", index)
        self.assertIn('id="resetLinkCreateBtn"', index)
        self.assertNotIn("function resetForm()", index)
        self.assertNotIn("function resetForm()", link_management)
        self.assertNotIn("resetForm", main)

        self.assertIn("resetButton.addEventListener('click'", link_management)
        self.assertIn("form.reset()", link_management)
        self.assertIn("showHideFields()", link_management)
        self.assertIn("window.resetLinkLivePreviews", index)

    def test_reset_preview_helper_clears_uploaded_and_refreshes_both_previews(self):
        index = (REPO_ROOT / "templates" / "index.html").read_text(encoding="utf-8")

        self.assertIn("window.resetLinkLivePreviews = function ()", index)
        self.assertIn("customUploadedImage = null;", index)
        self.assertIn("updateBehaviorLivePreview();", index)
        self.assertIn("updateLinkLivePreview();", index)

    def test_field_toggle_has_null_guards_and_updates_required_fields(self):
        link_management = (
            REPO_ROOT / "static" / "js" / "link_management.js"
        ).read_text(encoding="utf-8")
        main = (REPO_ROOT / "static" / "js" / "main.js").read_text(encoding="utf-8")

        self.assertIn("if (!behaviorRule) return;", link_management)
        self.assertIn("if (progressiveFields)", link_management)
        self.assertIn("if (passwordFields)", link_management)
        self.assertIn("returningUrl.required = isProgression", link_management)
        self.assertIn("ctaUrl.required = isProgression", link_management)
        self.assertIn("password.required = isPasswordProtected", link_management)
        self.assertNotIn("#standardInfo", main)
        self.assertNotIn("#progressionInfo", main)


if __name__ == "__main__":
    unittest.main()

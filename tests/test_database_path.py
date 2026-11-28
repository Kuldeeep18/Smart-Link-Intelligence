"""Tests for the centralized SQLite database path (issue #15)."""

import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PYTHON_SOURCES = ["app.py", "admin_panel.py", "ddos_protection.py", "database.py", "routes/links.py"]


def _database_from_fresh_process(env_overrides, cwd):
    """Import config in a new interpreter and return its DATABASE value."""
    env = {k: v for k, v in os.environ.items() if k != "SMARTLINK_DB"}
    env.update(env_overrides)
    env["PYTHONPATH"] = REPO_ROOT
    result = subprocess.run(
        [sys.executable, "-c", "import config; print(config.DATABASE)"],
        cwd=cwd, env=env, capture_output=True, text=True, check=True,
    )
    return result.stdout.strip()


class DatabasePathTests(unittest.TestCase):
    def test_default_is_repo_root_even_from_other_cwd(self):
        with tempfile.TemporaryDirectory() as other_dir:
            path = _database_from_fresh_process({}, cwd=other_dir)
        self.assertEqual(
            os.path.realpath(path), os.path.realpath(os.path.join(REPO_ROOT, "smart_links.db"))
        )

    def test_smartlink_db_env_var_overrides_default(self):
        with tempfile.TemporaryDirectory() as other_dir:
            custom = os.path.join(other_dir, "custom.db")
            path = _database_from_fresh_process({"SMARTLINK_DB": custom}, cwd=other_dir)
        self.assertEqual(path, custom)

    def test_modules_do_not_hardcode_database_filename(self):
        for relative in PYTHON_SOURCES:
            with open(os.path.join(REPO_ROOT, relative), encoding="utf-8") as handle:
                self.assertNotIn("smart_links.db", handle.read(), relative)


if __name__ == "__main__":
    unittest.main()

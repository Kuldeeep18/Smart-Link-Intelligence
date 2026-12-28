"""Regression tests ensuring deprecated UTC-now calls are removed across *.py files."""

import unittest
import warnings
from datetime import datetime
from pathlib import Path

from utils import utcnow

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestUtcnowNoDeprecation(unittest.TestCase):
    def test_utcnow_returns_naive_datetime_without_deprecation_warning(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", DeprecationWarning)
            now = utcnow()

        self.assertIsInstance(now, datetime)
        self.assertIsNone(now.tzinfo)
        dep_warnings = [w for w in caught if issubclass(w.category, DeprecationWarning)]
        self.assertEqual(dep_warnings, [])

    def test_no_python_file_calls_datetime_utcnow(self):
        needle = "datetime." + "utcnow"
        offenders = []
        for path in REPO_ROOT.rglob("*.py"):
            if ".venv" in path.parts or "venv" in path.parts:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            if needle in content:
                offenders.append(str(path.relative_to(REPO_ROOT)))
        self.assertEqual(offenders, [], f"Deprecated utcnow found in: {offenders}")


if __name__ == "__main__":
    unittest.main()

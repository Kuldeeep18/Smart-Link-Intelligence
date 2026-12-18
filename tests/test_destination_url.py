"""Tests for destination URL validation and normalization (#50)."""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from utils import normalize_destination_url


class TestNormalizeDestinationUrl:
    """Unit tests for utils.normalize_destination_url."""

    @pytest.mark.parametrize(
        "raw_url",
        [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(document.cookie)",
            "  javascript:alert(1)  ",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
            "//evil.example.com/phish",
            "/relative/path",
            "./local/path",
            "",
            "   ",
            None,
            "https://example.com/\nnewline",
            "https://example.com/\rreturn",
            "https://example.com/\x00null",
            "https://example.com/\x7fdel",
            "https://bad host.com/path",
            "https://",
            "http://",
        ],
    )
    def test_rejects_unsafe_or_invalid_urls(self, raw_url):
        assert normalize_destination_url(raw_url) is None

    def test_rejects_urls_exceeding_max_length(self):
        over_limit = "https://example.com/" + ("a" * 2040)
        assert len(over_limit) > 2048
        assert normalize_destination_url(over_limit) is None

    @pytest.mark.parametrize(
        ("raw_url", "expected"),
        [
            ("https://example.com", "https://example.com"),
            ("http://example.com/path?x=1&y=2#frag", "http://example.com/path?x=1&y=2#frag"),
            ("  https://example.com/trimmed  ", "https://example.com/trimmed"),
            ("HTTPS://example.com/Upper", "https://example.com/Upper"),
            ("HTTP://example.com:8080/api", "http://example.com:8080/api"),
            ("example.com/page", "https://example.com/page"),
            ("  example.org  ", "https://example.org"),
        ],
    )
    def test_accepts_and_normalizes_valid_urls(self, raw_url, expected):
        assert normalize_destination_url(raw_url) == expected

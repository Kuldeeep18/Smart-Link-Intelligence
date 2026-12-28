"""Unit tests for pure helpers in utils.py (issue #88).

Covers User-Agent parsing (device, browser, OS), ISP name normalization,
behavior classification rules, and LIKE-wildcard escaping for SQL ESCAPE '!'.
"""

import os
import sys
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import utils

CHROME_WIN = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
FIREFOX_LINUX = "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"
EDGE_WIN = CHROME_WIN + " Edg/120.0.2210.91"
OPERA_WIN = CHROME_WIN + " OPR/106.0.0.0"
SAFARI_MAC = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.1 Safari/605.1.15"
)
CHROME_MAC = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)
IPHONE = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1"
)
IPAD = (
    "Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1"
)
ANDROID_PHONE = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
)
ANDROID_TABLET = (
    "Mozilla/5.0 (Linux; Android 13; SM-X700) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Tablet"
)


class DetectDeviceTests(unittest.TestCase):
    def test_desktop_user_agents(self):
        self.assertEqual(utils.detect_device(CHROME_WIN), "Desktop")
        self.assertEqual(utils.detect_device(FIREFOX_LINUX), "Desktop")
        self.assertEqual(utils.detect_device(CHROME_MAC), "Desktop")

    def test_phone_user_agents_are_mobile(self):
        self.assertEqual(utils.detect_device(IPHONE), "Mobile")
        self.assertEqual(utils.detect_device(ANDROID_PHONE), "Mobile")

    def test_ipad_is_tablet(self):
        self.assertEqual(utils.detect_device(IPAD), "Tablet")

    def test_android_tablet_with_mobile_token_is_mobile(self):
        # Existing rule checks "mobile"/"android" before "tablet": an Android
        # tablet that only carries the "Tablet" token is still classed Mobile
        # because "android" matches first.
        self.assertEqual(utils.detect_device(ANDROID_TABLET), "Mobile")

    def test_case_insensitive(self):
        self.assertEqual(utils.detect_device("MOZILLA ANDROID"), "Mobile")
        self.assertEqual(utils.detect_device("IPAD"), "Tablet")

    def test_empty_and_unknown_default_to_desktop(self):
        self.assertEqual(utils.detect_device(""), "Desktop")
        self.assertEqual(utils.detect_device("unknown"), "Desktop")


class ParseBrowserTests(unittest.TestCase):
    def test_chrome_with_version(self):
        self.assertEqual(utils.parse_browser(CHROME_WIN), "Chrome (120.0.0.0)")

    def test_edge_wins_over_chrome(self):
        self.assertEqual(utils.parse_browser(EDGE_WIN), "Microsoft Edge (120.0.2210.91)")

    def test_opera_wins_over_chrome(self):
        self.assertEqual(utils.parse_browser(OPERA_WIN), "Opera (106.0.0.0)")

    def test_firefox(self):
        self.assertEqual(utils.parse_browser(FIREFOX_LINUX), "Firefox (121.0)")

    def test_safari_uses_version_token(self):
        self.assertEqual(utils.parse_browser(SAFARI_MAC), "Safari (17.1)")

    def test_chrome_on_mac_is_chrome_not_safari(self):
        self.assertEqual(utils.parse_browser(CHROME_MAC), "Chrome (120.0.0.0)")

    def test_internet_explorer_msie(self):
        ua = "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)"
        self.assertEqual(utils.parse_browser(ua), "Internet Explorer (8.0)")

    def test_internet_explorer_trident_rv(self):
        ua = "Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko"
        self.assertEqual(utils.parse_browser(ua), "Internet Explorer (11.0)")

    def test_chromium(self):
        ua = "Mozilla/5.0 (X11; Linux x86_64) Chromium/119.0 Safari/537.36"
        self.assertEqual(utils.parse_browser(ua), "Chromium")

    def test_unknown_browser(self):
        self.assertEqual(utils.parse_browser("curl/8.4.0"), "Unknown Browser")

    def test_missing_or_sentinel_is_unknown(self):
        self.assertEqual(utils.parse_browser(""), "Unknown")
        self.assertEqual(utils.parse_browser(None), "Unknown")
        self.assertEqual(utils.parse_browser("unknown"), "Unknown")

    def test_browser_without_version_returns_bare_name(self):
        self.assertEqual(utils.parse_browser("SomeChrome chrome"), "Chrome")


class ParseOsTests(unittest.TestCase):
    def test_windows_10_11_x64(self):
        self.assertEqual(utils.parse_os(CHROME_WIN), "Windows 10/11 x64")

    def test_windows_10_without_win64(self):
        ua = "Mozilla/5.0 (Windows NT 10.0; WOW64) Chrome/120"
        self.assertEqual(utils.parse_os(ua), "Windows 10/11")

    def test_older_windows_versions(self):
        cases = {
            "Mozilla/5.0 (Windows NT 6.3; Win64; x64)": "Windows 8.1",
            "Mozilla/5.0 (Windows NT 6.2; Win64; x64)": "Windows 8",
            "Mozilla/5.0 (Windows NT 6.1; Win64; x64)": "Windows 7",
            "Mozilla/5.0 (Windows NT 6.0)": "Windows Vista",
            "Mozilla/5.0 (Windows NT 5.1)": "Windows XP",
            "Mozilla/5.0 (Windows XP)": "Windows XP",
        }
        for ua, expected in cases.items():
            with self.subTest(ua=ua):
                self.assertEqual(utils.parse_os(ua), expected)

    def test_unversioned_windows(self):
        self.assertEqual(utils.parse_os("Mozilla/5.0 (Windows Phone 8)"), "Windows")

    def test_macos_version_underscores_become_dots(self):
        self.assertEqual(utils.parse_os(CHROME_MAC), "macOS 10.15")

    def test_macos_without_version(self):
        self.assertEqual(utils.parse_os("Mozilla/5.0 (Macintosh; mac os x)"), "macOS")

    def test_iphone_ios_version(self):
        self.assertEqual(utils.parse_os(IPHONE), "iOS 17.2 (iPhone)")

    def test_iphone_without_version(self):
        self.assertEqual(utils.parse_os("Mozilla/5.0 (iPhone)"), "iOS (iPhone)")

    def test_ipad(self):
        self.assertEqual(utils.parse_os(IPAD), "iOS (iPad)")

    def test_android_version(self):
        self.assertEqual(utils.parse_os(ANDROID_PHONE), "Android 14")

    def test_android_without_version(self):
        self.assertEqual(utils.parse_os("Mozilla/5.0 (Linux; Android)"), "Android")

    def test_linux_distributions(self):
        self.assertEqual(utils.parse_os("Mozilla/5.0 (X11; Ubuntu; Linux x86_64)"), "Ubuntu Linux")
        self.assertEqual(utils.parse_os("Mozilla/5.0 (X11; Fedora; Linux x86_64)"), "Fedora Linux")
        self.assertEqual(utils.parse_os(FIREFOX_LINUX), "Linux")

    def test_chrome_os(self):
        ua = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0)"
        self.assertEqual(utils.parse_os(ua), "Chrome OS")

    def test_unknown_os(self):
        self.assertEqual(utils.parse_os("curl/8.4.0"), "Unknown OS")

    def test_missing_or_sentinel_is_unknown(self):
        self.assertEqual(utils.parse_os(""), "Unknown")
        self.assertEqual(utils.parse_os(None), "Unknown")
        self.assertEqual(utils.parse_os("unknown"), "Unknown")


class NormalizeIspTests(unittest.TestCase):
    def test_missing_or_unknown_maps_to_other(self):
        self.assertEqual(utils.normalize_isp(""), "Other/Unknown")
        self.assertEqual(utils.normalize_isp(None), "Other/Unknown")
        self.assertEqual(utils.normalize_isp("Unknown"), "Other/Unknown")
        self.assertEqual(utils.normalize_isp("UNKNOWN"), "Other/Unknown")

    def test_reliance_jio_variants(self):
        for name in ("Reliance Jio Infocomm Limited", "RelianceJio", "reliance jio"):
            with self.subTest(name=name):
                self.assertEqual(utils.normalize_isp(name), "Reliance Jio")

    def test_airtel_variants(self):
        for name in ("Bharti Airtel Limited", "Airtel Broadband", "bharti airtel"):
            with self.subTest(name=name):
                self.assertEqual(utils.normalize_isp(name), "Bharti Airtel")

    def test_vodafone_idea_variants(self):
        for name in ("Vodafone Idea Ltd", "Vodafone India", "Idea Cellular"):
            with self.subTest(name=name):
                self.assertEqual(utils.normalize_isp(name), "Vi (Vodafone Idea)")

    def test_bsnl_variants(self):
        self.assertEqual(utils.normalize_isp("BSNL"), "BSNL")
        self.assertEqual(utils.normalize_isp("Bharat Sanchar Nigam Ltd"), "BSNL")

    def test_tata_variants(self):
        self.assertEqual(utils.normalize_isp("Tata Tele Business Services"), "Tata")
        self.assertEqual(utils.normalize_isp("Tata Communications"), "Tata")

    def test_trailing_dot_and_whitespace_stripped(self):
        self.assertEqual(utils.normalize_isp("  Comcast Cable.  "), "Comcast Cable")

    def test_unrecognised_name_returned_trimmed(self):
        self.assertEqual(utils.normalize_isp("  Acme Fibre  "), "Acme Fibre")


class ClassifyBehaviorTests(unittest.TestCase):
    NOW = datetime(2026, 1, 10, 12, 0, 0)

    def _visits(self, *hours_ago):
        return [{"ts": (self.NOW - timedelta(hours=h)).isoformat()} for h in hours_ago]

    def _classify(self, visits, per_session, rule=None):
        with patch.object(utils, "query_db", return_value={"c": per_session}):
            return utils.classify_behavior(1, "sess", visits, self.NOW, rule)

    def test_defaults_curious_with_no_history(self):
        self.assertEqual(self._classify([], 1), ("Curious", 1))

    def test_default_interested_needs_two_recent_visits(self):
        self.assertEqual(self._classify(self._visits(1, 2), 2), ("Interested", 2))

    def test_visits_outside_default_window_do_not_count(self):
        # RETURNING_WINDOW_HOURS is 48; 49h ago falls outside.
        self.assertEqual(self._classify(self._visits(1, 49), 2), ("Curious", 2))

    def test_default_highly_engaged_at_multi_click_threshold(self):
        # MULTI_CLICK_THRESHOLD is 3.
        self.assertEqual(self._classify([], 3), ("Highly engaged", 3))
        self.assertEqual(self._classify([], 2), ("Curious", 2))

    def test_engaged_takes_precedence_over_interested(self):
        self.assertEqual(self._classify(self._visits(1, 2, 3), 5), ("Highly engaged", 5))

    def test_custom_rule_thresholds(self):
        rule = {"returning_window_hours": 6, "interested_threshold": 3, "engaged_threshold": 5}
        # Two visits inside 6h is below the custom threshold of 3.
        self.assertEqual(self._classify(self._visits(1, 2), 4, rule), ("Curious", 4))
        # Three inside 6h, and a 4h-old visit is still in window.
        self.assertEqual(self._classify(self._visits(1, 2, 4), 4, rule), ("Interested", 4))
        # Visit at 7h is outside the 6h window.
        self.assertEqual(self._classify(self._visits(1, 2, 7), 4, rule), ("Curious", 4))
        self.assertEqual(self._classify([], 5, rule), ("Highly engaged", 5))

    def test_partial_custom_rule_falls_back_to_defaults(self):
        rule = {"engaged_threshold": 10}
        # Missing keys use defaults: interested threshold 2 within 48h.
        self.assertEqual(self._classify(self._visits(1, 2), 1, rule), ("Interested", 1))
        self.assertEqual(self._classify([], 9, rule), ("Curious", 9))

    def test_no_session_row_counts_as_zero(self):
        with patch.object(utils, "query_db", return_value=None):
            self.assertEqual(utils.classify_behavior(1, "s", [], self.NOW), ("Curious", 0))

    def test_ignores_other_sessions_when_session_id_present(self):
        mixed = [
            {"ts": (self.NOW - timedelta(minutes=1)).isoformat(), "session_id": "other-1"},
            {"ts": (self.NOW - timedelta(minutes=2)).isoformat(), "session_id": "other-2"},
            {"ts": (self.NOW - timedelta(minutes=3)).isoformat(), "session_id": "sess"},
        ]
        self.assertEqual(self._classify(mixed, 1), ("Curious", 1))

    def test_include_current_counts_pre_insert_visit(self):
        with patch.object(utils, "query_db", return_value={"c": 0}):
            self.assertEqual(utils.classify_behavior(1, "sess", [], self.NOW, include_current=True), ("Curious", 1))
        with patch.object(utils, "query_db", return_value={"c": 1}):
            self.assertEqual(
                utils.classify_behavior(1, "sess", self._visits(1), self.NOW, include_current=True),
                ("Interested", 2),
            )
            self.assertEqual(
                utils.classify_behavior(1, "sess", self._visits(49), self.NOW, include_current=True),
                ("Curious", 2),
            )
        with patch.object(utils, "query_db", return_value={"c": 2}):
            self.assertEqual(
                utils.classify_behavior(1, "sess", self._visits(1, 2), self.NOW, include_current=True),
                ("Highly engaged", 3),
            )

    def test_decide_target_progression_follows_classified_behavior(self):
        link = {
            "behavior_rule": "progression",
            "primary_url": "https://example.com/primary",
            "returning_url": "https://example.com/returning",
            "cta_url": "https://example.com/cta",
        }
        # Custom thresholds may leave session 2 Curious or session 3 Interested.
        self.assertEqual(utils.decide_target(link, "Curious", 2), "https://example.com/primary")
        self.assertEqual(utils.decide_target(link, "Interested", 3), "https://example.com/returning")
        self.assertEqual(utils.decide_target(link, "Highly engaged", 5), "https://example.com/cta")


class EscapeLikePatternTests(unittest.TestCase):
    def test_plain_text_is_wrapped(self):
        self.assertEqual(utils.escape_like_pattern("abc"), "%abc%")

    def test_percent_is_escaped(self):
        self.assertEqual(utils.escape_like_pattern("50%"), "%50!%%")

    def test_underscore_is_escaped(self):
        self.assertEqual(utils.escape_like_pattern("my_link"), "%my!_link%")

    def test_escape_char_itself_is_escaped_first(self):
        # "!" must be doubled before % and _ are prefixed, otherwise the
        # escape markers would be doubled too.
        self.assertEqual(utils.escape_like_pattern("!%"), "%!!!%%")
        self.assertEqual(utils.escape_like_pattern("a!_b"), "%a!!!_b%")

    def test_empty_string(self):
        self.assertEqual(utils.escape_like_pattern(""), "%%")

    def test_escape_like_alone(self):
        self.assertEqual(utils.escape_like("%_!"), "!%!_!!")


if __name__ == "__main__":
    unittest.main()

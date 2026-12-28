"""Unit tests for IP validation, bounded TTL geo/ISP caches, and bounded DDoS request cache."""

import socket
import threading
import unittest
from unittest.mock import MagicMock, patch

import utils
from ddos_protection import DDoSProtection


class FakeClock:
    def __init__(self, initial=1000.0):
        self.now = float(initial)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class TestBoundedTTLCache(unittest.TestCase):
    def test_ttl_expiration_and_lru_eviction(self):
        clock = FakeClock()
        cache = utils.BoundedTTLCache(max_keys=2, ttl_seconds=10.0, clock=clock)

        cache.set("a", {"v": 1})
        cache.set("b", {"v": 2})
        # Touch "a" so "b" becomes LRU
        self.assertEqual(cache.get("a"), {"v": 1})
        cache.set("c", {"v": 3})

        self.assertIsNone(cache.get("b"))
        self.assertEqual(cache.get("a"), {"v": 1})
        self.assertEqual(cache.get("c"), {"v": 3})

        clock.advance(11.0)
        self.assertIsNone(cache.get("a"))
        self.assertIsNone(cache.get("c"))
        self.assertEqual(len(cache), 0)

    def test_concurrent_reads_and_writes_stay_bounded(self):
        cache = utils.BoundedTTLCache(max_keys=32, ttl_seconds=60.0)
        errors = []

        def worker(tid):
            try:
                for i in range(100):
                    key = f"k-{tid}-{i}"
                    cache.set(key, {"tid": tid, "i": i})
                    _ = cache.get(key)
            except Exception as exc:  # pragma: no cover - defensive
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertLessEqual(len(cache), 32)


class TestGeoAndIspValidationAndCaching(unittest.TestCase):
    def setUp(self):
        utils.geo_cache.clear()
        utils.isp_cache.clear()
        utils._public_ip_cache.clear()

    def tearDown(self):
        utils.geo_cache.clear()
        utils.isp_cache.clear()
        utils._public_ip_cache.clear()

    def test_non_ip_strings_rejected_before_network_or_dns(self):
        invalid_inputs = [
            "",
            "   ",
            "unknown",
            "not-an-ip",
            "8.8.8.8/admin",
            "1.2.3.4?foo=bar",
            "localhost",
            None,
        ]
        with patch("utils.requests.get") as mock_get, \
             patch("utils.get_public_ip_fallback") as mock_fallback, \
             patch("socket.gethostbyaddr") as mock_dns:
            for bad in invalid_inputs:
                geo = utils.get_api_location(bad)
                isp = utils.get_isp_info(bad)
                self.assertEqual(geo, {"status": "fail"})
                self.assertEqual(isp, {"isp": "Unknown", "hostname": "Unknown", "org": "Unknown"})

            mock_get.assert_not_called()
            mock_fallback.assert_not_called()
            mock_dns.assert_not_called()

    def test_non_global_ipv4_and_ipv6_classified_as_private(self):
        non_global_ips = [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.10",
            "169.254.169.254",
            "::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
        ]
        with patch("utils.get_public_ip_fallback", return_value=None) as mock_fallback, \
             patch("utils.requests.get") as mock_get, \
             patch("socket.gethostbyaddr") as mock_dns:
            for ip in non_global_ips:
                geo = utils.get_api_location(ip)
                self.assertEqual(geo, {"status": "private"}, f"Expected private for {ip}")
                isp = utils.get_isp_info(ip)
                self.assertEqual(isp["isp"], "Local Network", f"Expected Local Network for {ip}")

            mock_get.assert_not_called()
            mock_dns.assert_not_called()
            self.assertEqual(mock_fallback.call_count, len(non_global_ips) * 2)

    def test_detect_region_and_detailed_location_deduplicate_geo_lookup(self):
        import os

        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {
            "country_name": "United States",
            "country_code": "US",
            "region_name": "California",
            "city_name": "Mountain View",
            "latitude": 37.386,
            "longitude": -122.0838,
            "time_zone": "-08:00",
            "isp": "Google LLC",
            "as": "AS15169 Google LLC",
        }
        with patch.dict(os.environ, {"IP2LOCATION_API_KEY": "test-key"}, clear=False), \
             patch("utils.requests.get", return_value=fake_resp) as mock_get:
            region = utils.detect_region("8.8.8.8")
            details = utils.get_detailed_location("8.8.8.8")

        self.assertEqual(region, "Mountain View, United States")
        self.assertEqual(details["country"], "United States")
        self.assertEqual(details["city"], "Mountain View")
        self.assertEqual(mock_get.call_count, 1)

    def test_private_ip_deduplicates_public_ip_fallback_across_calls(self):
        import os

        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {
            "country_name": "India",
            "country_code": "IN",
            "region_name": "Karnataka",
            "city_name": "Bengaluru",
            "latitude": 12.97,
            "longitude": 77.59,
            "time_zone": "+05:30",
            "isp": "Reliance Jio",
            "as": "AS55836",
        }
        isp_resp = MagicMock()
        isp_resp.status_code = 200
        isp_resp.json.return_value = {"isp": "Reliance Jio Infocomm", "org": "Jio"}

        with patch.dict(os.environ, {"IP2LOCATION_API_KEY": "test-key"}, clear=False), \
             patch("utils.get_public_ip_fallback", return_value="103.21.244.1") as mock_fallback, \
             patch("utils.requests.get", side_effect=[fake_resp, isp_resp]) as mock_get, \
             patch("socket.gethostbyaddr", side_effect=socket.herror("no rdns")):
            region = utils.detect_region("172.16.0.10")
            details = utils.get_detailed_location("172.16.0.10")
            isp = utils.get_isp_info("172.16.0.10")

        self.assertEqual(region, "Bengaluru, India")
        self.assertEqual(details["city"], "Bengaluru")
        self.assertEqual(isp["isp"], "Reliance Jio")
        self.assertEqual(mock_fallback.call_count, 1)
        self.assertEqual(mock_get.call_count, 2)


class TestDDoSProtectionBoundedCache(unittest.TestCase):
    def test_request_cache_enforces_max_keys_and_thread_safety(self):
        ddos = DDoSProtection(":memory:", max_cache_keys=10, cleanup_interval_seconds=60)
        with patch.object(ddos, "get_link_rules", return_value=ddos.rate_limits.copy()):
            errors = []

            def hit(tid):
                try:
                    for i in range(25):
                        allowed, status = ddos.check_rate_limit(f"203.0.113.{(tid * 25 + i) % 50}")
                        self.assertTrue(allowed)
                        self.assertEqual(status, "allowed")
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=hit, args=(t,)) for t in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            self.assertLessEqual(len(ddos.request_cache), 10)


if __name__ == "__main__":
    unittest.main()

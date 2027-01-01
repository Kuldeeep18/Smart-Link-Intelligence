"""Tests for shared SQLite / optional Redis / memory RateLimitStore backends (#210)."""

import builtins
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import config
import database
from ddos_protection import DDoSProtection
from rate_limiter import (
    ApiKeyRateLimiter,
    AuthRateLimiter,
    MemoryRateLimitStore,
    RedisRateLimitStore,
    SQLiteRateLimitStore,
    create_rate_limit_store,
)


class FakeClock:
    def __init__(self, initial: float = 1_700_000_000.0):
        self.now = float(initial)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


class FakeRedisClient:
    """Minimal in-memory Redis double exercising RedisRateLimitStore commands."""

    def __init__(self):
        self.zsets: dict[str, dict[str, float]] = {}
        self.ttls: dict[str, int] = {}
        self.last_eval_args = None

    def eval(self, script, numkeys, *keys_and_args):
        self.last_eval_args = (script, numkeys, keys_and_args)
        keys = list(keys_and_args[:numkeys])
        args = list(keys_and_args[numkeys:])

        # Distinguish record vs check_and_record script by checking signature.
        if "num_rules" in script:
            now = float(args[0])
            inclusive = bool(int(args[1]))
            retention = float(args[2])
            member = str(args[3])
            num_rules = int(args[4])
            idx = 5
            max_retry = 0
            violated_idx = 0

            for _ in range(num_rules):
                key_idx = int(args[idx])
                max_req = int(args[idx + 1])
                window = float(args[idx + 2])
                idx += 3
                key = keys[key_idx - 1]
                cutoff = now - window
                zset = self.zsets.setdefault(key, {})
                for m in [m for m, s in zset.items() if s <= cutoff]:
                    del zset[m]
                active = sorted(s for s in zset.values() if s > cutoff)
                exceeded = len(active) > max_req if inclusive else len(active) >= max_req
                if exceeded:
                    threshold = max_req + 1 if inclusive else max_req
                    oldest = active[max(0, len(active) - threshold)]
                    import math
                    retry = max(1, int(math.ceil(oldest + window - now)))
                    if retry > max_retry:
                        max_retry = retry
                        violated_idx = key_idx

            if max_retry > 0:
                return [0, max_retry, violated_idx]

            num_record = int(args[idx])
            idx += 1
            ttl_ms = max(1000, int(retention * 1000))
            for _ in range(num_record):
                key_idx = int(args[idx])
                idx += 1
                key = keys[key_idx - 1]
                self.zsets.setdefault(key, {})[member] = now
                self.ttls[key] = ttl_ms
            return [1, 0, 0]

        key = keys[0]
        now = float(args[0])
        max_req = int(args[1])
        window = float(args[2])
        member = str(args[3])
        cutoff = now - window
        zset = self.zsets.setdefault(key, {})
        for m in [m for m, s in zset.items() if s <= cutoff]:
            del zset[m]
        if len(zset) < max_req:
            zset[member] = now
            self.ttls[key] = max(1000, int(window * 1000))
            return 1
        return 0

    def zcount(self, key, min_score, max_score):
        zset = self.zsets.get(key, {})
        cutoff = float(str(min_score).lstrip("("))
        return sum(1 for s in zset.values() if s > cutoff)

    def delete(self, *keys):
        removed = 0
        for key in keys:
            if key in self.zsets:
                del self.zsets[key]
                removed += 1
            self.ttls.pop(key, None)
        return removed

    def scan_iter(self, match="*"):
        prefix = match.rstrip("*")
        return [k for k in list(self.zsets.keys()) if k.startswith(prefix)]


class ThreadSafeFakeRedisClient(FakeRedisClient):
    """Serialize FakeRedis eval calls like Redis's atomic command execution."""

    def __init__(self):
        super().__init__()
        self._eval_lock = threading.Lock()

    def eval(self, script, numkeys, *keys_and_args):
        with self._eval_lock:
            return super().eval(script, numkeys, *keys_and_args)


class TestSQLiteRateLimitStore(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmpdir.cleanup)
        self.db_path = os.path.join(self.tmpdir.name, "shared_rl.db")
        self.orig_config_db = config.DATABASE
        self.orig_database_db = database.DATABASE
        config.DATABASE = self.db_path
        database.DATABASE = self.db_path
        database.ensure_db()

    def tearDown(self):
        config.DATABASE = self.orig_config_db
        database.DATABASE = self.orig_database_db

    def test_ensure_db_creates_table_and_indexes(self):
        conn = sqlite3.connect(self.db_path)
        tables = {
            r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        indexes = {
            r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
        }
        conn.close()
        self.assertIn("rate_limit_entries", tables)
        self.assertIn("idx_rate_limit_key_ts", indexes)
        self.assertIn("idx_rate_limit_expires_at", indexes)

    def test_two_auth_limiters_share_sqlite_window_and_account_clear(self):
        clock = FakeClock()
        worker_a = AuthRateLimiter(
            limits={"login": (3, 60)}, clock=clock, backend="sqlite", db_path=self.db_path
        )
        worker_b = AuthRateLimiter(
            limits={"login": (3, 60)}, clock=clock, backend="sqlite", db_path=self.db_path
        )

        # Requests alternate across two separate worker instances
        self.assertEqual(worker_a.check_and_record("login", "198.51.100.1", "alice"), (True, 0))
        self.assertEqual(worker_b.check_and_record("login", "198.51.100.1", "alice"), (True, 0))
        self.assertEqual(worker_a.check_and_record("login", "198.51.100.1", "alice"), (True, 0))

        allowed, retry_after = worker_b.check_and_record("login", "198.51.100.1", "alice")
        self.assertFalse(allowed)
        self.assertEqual(retry_after, 60)

        # Account bucket visible across workers and cleared across workers
        self.assertTrue(worker_a.has_account_bucket("login", "alice"))
        worker_b.clear_account("login", "alice")
        self.assertFalse(worker_a.has_account_bucket("login", "alice"))

        # Advancing clock past expiry restores IP quota on both workers
        clock.advance(61)
        self.assertEqual(worker_b.check_and_record("login", "198.51.100.1", "alice"), (True, 0))

    def test_two_api_limiters_share_sqlite_window_and_reset_only_api_entries(self):
        clock = FakeClock()
        shared_store = SQLiteRateLimitStore(self.db_path)
        api_a = ApiKeyRateLimiter(
            max_requests=2, window_seconds=60, clock=clock, store=shared_store
        )
        api_b = ApiKeyRateLimiter(
            max_requests=2, window_seconds=60, clock=clock,
            store=SQLiteRateLimitStore(self.db_path),
        )
        auth = AuthRateLimiter(
            limits={"login": (2, 60)}, clock=clock, db_path=self.db_path
        )
        shared_store.check_and_record(
            [("ddos:198.51.100.8", 2, 60.0)],
            ["ddos:198.51.100.8"],
            clock(),
        )

        self.assertEqual(api_a.check_and_record(42), (True, 2, 1, 0))
        self.assertEqual(api_b.check_and_record(42), (True, 2, 0, 0))
        self.assertEqual(api_a.check_and_record(42), (False, 2, 0, 60))
        self.assertEqual(auth.check_and_record("login", "198.51.100.8", "alice"), (True, 0))

        api_b.reset()

        self.assertEqual(api_a.check_and_record(42), (True, 2, 1, 0))
        self.assertTrue(auth.has_account_bucket("login", "alice"))
        self.assertEqual(shared_store.count("ddos:198.51.100.8", clock() - 60), 1)

    def test_concurrent_api_limiters_share_sqlite_quota(self):
        clock = FakeClock()
        limiters = [
            ApiKeyRateLimiter(
                max_requests=5, window_seconds=60, clock=clock,
                backend="sqlite", db_path=self.db_path,
            )
            for _ in range(4)
        ]
        results: list[bool] = []
        results_lock = threading.Lock()
        barrier = threading.Barrier(20)

        def hit(idx):
            barrier.wait()
            allowed, _, _, _ = limiters[idx % len(limiters)].check_and_record("shared")
            with results_lock:
                results.append(allowed)

        threads = [threading.Thread(target=hit, args=(i,)) for i in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(results.count(True), 5)
        self.assertEqual(results.count(False), 15)

    def test_two_ddos_instances_share_sqlite_window_and_violation_classification(self):
        clock = FakeClock()
        worker_a = DDoSProtection(self.db_path, backend="sqlite", clock=clock)
        worker_b = DDoSProtection(self.db_path, backend="sqlite", clock=clock)

        rules = worker_a.rate_limits.copy()
        rules["requests_per_ip_per_minute"] = 3
        rules["requests_per_ip_per_hour"] = 100
        rules["burst_threshold"] = 100

        with (
            patch.object(worker_a, "get_link_rules", return_value=rules),
            patch.object(worker_b, "get_link_rules", return_value=rules),
            patch.object(worker_a, "_log_ddos_event") as log_a,
            patch.object(worker_b, "_log_ddos_event") as log_b,
        ):
            # inclusive_limit=True allows 4 hits (0,1,2,3 <= 3), blocks 5th
            self.assertEqual(worker_a.check_rate_limit("203.0.113.5", link_id=1), (True, "allowed"))
            self.assertEqual(worker_b.check_rate_limit("203.0.113.5", link_id=1), (True, "allowed"))
            self.assertEqual(worker_a.check_rate_limit("203.0.113.5", link_id=1), (True, "allowed"))
            self.assertEqual(worker_b.check_rate_limit("203.0.113.5", link_id=1), (True, "allowed"))

            self.assertEqual(worker_b.check_rate_limit("203.0.113.5", link_id=1), (False, "rate_limited"))
            log_b.assert_called_once_with(1, "rate_limit", 2, "203.0.113.5")
            log_a.assert_not_called()

            # Burst classification
            rules_burst = rules.copy()
            rules_burst["requests_per_ip_per_minute"] = 100
            rules_burst["burst_threshold"] = 1
            with (
                patch.object(worker_a, "get_link_rules", return_value=rules_burst),
                patch.object(worker_b, "get_link_rules", return_value=rules_burst),
            ):
                self.assertEqual(worker_a.check_rate_limit("203.0.113.9", link_id=2), (True, "allowed"))
                self.assertEqual(worker_b.check_rate_limit("203.0.113.9", link_id=2), (True, "allowed"))
                self.assertEqual(worker_a.check_rate_limit("203.0.113.9", link_id=2), (False, "burst_attack"))
                log_a.assert_called_once_with(2, "burst_attack", 4, "203.0.113.9")

    def test_concurrent_multi_instance_auth_limiting_is_atomic(self):
        clock = FakeClock()
        limiters = [
            AuthRateLimiter(
                limits={"login": (5, 60)}, clock=clock, backend="sqlite", db_path=self.db_path
            )
            for _ in range(4)
        ]
        results: list[bool] = []
        results_lock = threading.Lock()
        barrier = threading.Barrier(20)

        def hit(idx):
            barrier.wait()
            allowed, _ = limiters[idx % len(limiters)].check_and_record(
                "login", "198.51.100.77", "shared-acct"
            )
            with results_lock:
                results.append(allowed)

        threads = [threading.Thread(target=hit, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(results.count(True), 5)
        self.assertEqual(results.count(False), 15)

    def test_expired_sqlite_entries_are_pruned_periodically(self):
        clock = FakeClock()
        store = SQLiteRateLimitStore(
            self.db_path, cleanup_interval_seconds=30, cleanup_every_n=50
        )
        for i in range(15):
            store.check_and_record([(f"k:{i}", 5, 60.0)], [f"k:{i}"], clock())

        conn = sqlite3.connect(self.db_path)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM rate_limit_entries").fetchone()[0], 15
        )
        conn.close()

        # Advance beyond window and cleanup interval; next write triggers global prune
        clock.advance(65)
        store.check_and_record([("k:fresh", 5, 60.0)], ["k:fresh"], clock())

        conn = sqlite3.connect(self.db_path)
        remaining = conn.execute("SELECT bucket_key FROM rate_limit_entries").fetchall()
        conn.close()
        self.assertEqual(remaining, [("k:fresh",)])


class TestRateLimitStoreFactoryAndRedis(unittest.TestCase):
    def test_memory_fallback_for_in_memory_sqlite_db(self):
        store = create_rate_limit_store("sqlite", db_path=":memory:")
        self.assertIsInstance(store, MemoryRateLimitStore)

    def test_invalid_backend_raises_value_error(self):
        with self.assertRaises(ValueError):
            create_rate_limit_store("unknown_backend")

    def test_redis_missing_url_raises_value_error(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("RATE_LIMIT_STORAGE_URL", None)
            os.environ.pop("REDIS_URL", None)
            with patch.object(config, "RATE_LIMIT_STORAGE_URL", ""):
                with self.assertRaises(ValueError):
                    create_rate_limit_store("redis")

    def test_redis_missing_package_raises_runtime_error(self):
        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name == "redis":
                raise ImportError("No module named 'redis'")
            return real_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=fake_import):
            with self.assertRaises(RuntimeError) as ctx:
                RedisRateLimitStore("redis://localhost:6379/0")
        self.assertIn("redis", str(ctx.exception).lower())

    def test_redis_store_shares_window_across_auth_and_ddos_instances(self):
        fake_redis = FakeRedisClient()
        clock = FakeClock()

        store_a = RedisRateLimitStore(client=fake_redis, key_prefix="test:rl:")
        store_b = RedisRateLimitStore(client=fake_redis, key_prefix="test:rl:")

        auth_a = AuthRateLimiter(limits={"login": (2, 60)}, clock=clock, store=store_a)
        auth_b = AuthRateLimiter(limits={"login": (2, 60)}, clock=clock, store=store_b)

        self.assertEqual(auth_a.check_and_record("login", "198.51.100.1", "bob"), (True, 0))
        self.assertEqual(auth_b.check_and_record("login", "198.51.100.1", "bob"), (True, 0))
        allowed, retry_after = auth_a.check_and_record("login", "198.51.100.1", "bob")
        self.assertFalse(allowed)
        self.assertEqual(retry_after, 60)

        self.assertTrue(auth_b.has_account_bucket("login", "bob"))
        auth_a.clear_account("login", "bob")
        self.assertFalse(auth_b.has_account_bucket("login", "bob"))

        clock.advance(61)
        self.assertEqual(auth_b.check_and_record("login", "198.51.100.1", "bob"), (True, 0))

        # Prefix-scoped clear removes only matching keys
        fake_redis.zsets["unrelated:key"] = {"m": 1.0}
        store_a.clear()
        self.assertIn("unrelated:key", fake_redis.zsets)
        self.assertEqual(
            [k for k in fake_redis.zsets if k.startswith("test:rl:")], []
        )

    def test_two_api_limiters_share_fake_redis_window_and_reset_only_api_entries(self):
        fake_redis = FakeRedisClient()
        clock = FakeClock()
        api_a = ApiKeyRateLimiter(
            max_requests=2, window_seconds=60, clock=clock,
            store=RedisRateLimitStore(client=fake_redis, key_prefix="test:rl:"),
        )
        api_b = ApiKeyRateLimiter(
            max_requests=2, window_seconds=60, clock=clock,
            store=RedisRateLimitStore(client=fake_redis, key_prefix="test:rl:"),
        )
        auth = AuthRateLimiter(
            limits={"login": (2, 60)},
            clock=clock,
            store=RedisRateLimitStore(client=fake_redis, key_prefix="test:rl:"),
        )
        ddos_store = RedisRateLimitStore(client=fake_redis, key_prefix="test:rl:")
        ddos_store.check_and_record(
            [("ddos:198.51.100.9", 2, 60.0)],
            ["ddos:198.51.100.9"],
            clock(),
        )

        self.assertEqual(api_a.check_and_record(9), (True, 2, 1, 0))
        self.assertEqual(api_b.check_and_record(9), (True, 2, 0, 0))
        self.assertEqual(api_a.check_and_record(9), (False, 2, 0, 60))
        self.assertEqual(auth.check_and_record("login", "198.51.100.9", "alice"), (True, 0))

        api_a.reset()

        self.assertEqual(api_b.check_and_record(9), (True, 2, 1, 0))
        self.assertTrue(auth.has_account_bucket("login", "alice"))
        self.assertEqual(ddos_store.count("ddos:198.51.100.9", clock() - 60), 1)

    def test_api_limiter_uses_memory_for_in_memory_sqlite_fallback(self):
        clock = FakeClock()
        limiter = ApiKeyRateLimiter(
            max_requests=1, window_seconds=60, clock=clock,
            backend="sqlite", db_path=":memory:",
        )

        self.assertIsInstance(limiter.store, MemoryRateLimitStore)
        self.assertEqual(limiter.check_and_record("memory"), (True, 1, 0, 0))
        self.assertEqual(limiter.check_and_record("memory"), (False, 1, 0, 60))
        clock.advance(61)
        self.assertEqual(limiter.check_and_record("memory"), (True, 1, 0, 0))

    def test_concurrent_api_limiters_share_fake_redis_quota(self):
        fake_redis = ThreadSafeFakeRedisClient()
        clock = FakeClock()
        limiters = [
            ApiKeyRateLimiter(
                max_requests=5,
                window_seconds=60,
                clock=clock,
                store=RedisRateLimitStore(client=fake_redis, key_prefix="test:rl:"),
            )
            for _ in range(4)
        ]
        results: list[bool] = []
        results_lock = threading.Lock()
        barrier = threading.Barrier(20)

        def hit(idx):
            barrier.wait()
            allowed, _, _, _ = limiters[idx % len(limiters)].check_and_record("shared")
            with results_lock:
                results.append(allowed)

        threads = [threading.Thread(target=hit, args=(i,)) for i in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(results.count(True), 5)
        self.assertEqual(results.count(False), 15)

    def test_env_var_selects_backend(self):
        with patch.dict(os.environ, {"RATE_LIMIT_BACKEND": "memory"}):
            self.assertIsInstance(create_rate_limit_store(), MemoryRateLimitStore)


if __name__ == "__main__":
    unittest.main()

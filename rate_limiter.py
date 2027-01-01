"""
Smart Link Intelligence - Sliding-Window Rate Limiter & Shared Storage Backends.

Supports three pluggable ``RateLimitStore`` backends configured via
``RATE_LIMIT_BACKEND`` (default: ``sqlite``):

- ``sqlite``: Shared transactional sliding-window table in SQLite (WAL mode)
  with ``BEGIN IMMEDIATE`` locking and periodic expired-entry pruning, safe
  across multiple Gunicorn/WSGI workers with zero external infrastructure.
- ``redis``: Optional atomic Lua-backed sliding-window store using Redis
  sorted sets (configured via ``RATE_LIMIT_STORAGE_URL`` or ``REDIS_URL``).
- ``memory``: Lightweight bounded LRU in-process store for isolated tests.
"""

from abc import ABC, abstractmethod
from collections import OrderedDict, deque
import hashlib
import math
import os
import sqlite3
import threading
import time
import uuid
from flask import current_app, flash, has_app_context, jsonify, make_response, render_template, request

import config
from database import BUSY_TIMEOUT_MS
from utils import get_client_ip

# Default limits as (max_requests, window_seconds) per endpoint action.
DEFAULT_AUTH_RATE_LIMITS: dict[str, tuple[int, int]] = {
    "login": (5, 60),
    "admin_login": (5, 300),
    "signup": (5, 300),
    "forgot_password": (5, 300),
    "reset_password": (5, 300),
    "contact": (5, 300),
    "link_password": (5, 300),
}

DEFAULT_MAX_KEYS = 10_000
DEFAULT_API_RATE_LIMIT: tuple[int, int] = (60, 60)
SUPPORTED_RATE_LIMIT_BACKENDS = ("memory", "sqlite", "redis")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_positive_int(raw: str | None, fallback: int) -> int:
    if raw is None:
        return fallback
    try:
        parsed = int(str(raw).strip())
        return parsed if parsed > 0 else fallback
    except (ValueError, TypeError):
        return fallback


def _hash_identifier(identifier: str) -> str:
    """Return a fixed-length SHA-256 digest for normalized account identifiers."""
    return hashlib.sha256(identifier.encode("utf-8")).hexdigest()


def _normalize_ip_key(ip_address: str) -> str:
    ip_norm = (ip_address or "unknown").strip() or "unknown"
    if len(ip_norm) > 64:
        return f"sha256:{hashlib.sha256(ip_norm.encode('utf-8')).hexdigest()}"
    return ip_norm


def _compute_retry_after(
    timestamps: list[float], max_requests: int, window_seconds: float, now: float, inclusive_limit: bool
) -> int:
    """Compute seconds until the earliest blocking request exits the window."""
    # If inclusive_limit is True, count > max_requests blocks, so max_requests + 1
    # timestamps are blocking; otherwise count >= max_requests blocks.
    threshold = max_requests + 1 if inclusive_limit else max_requests
    idx = max(0, len(timestamps) - threshold)
    oldest_blocking = timestamps[idx]
    return max(1, int(math.ceil(oldest_blocking + window_seconds - now)))


class RateLimitStore(ABC):
    """Abstract sliding-window timestamp store for rate limiters."""

    @abstractmethod
    def check_and_record(
        self,
        check_rules: list[tuple[str, int, float]],
        record_keys: list[str],
        now: float,
        *,
        inclusive_limit: bool = False,
        retention_window: float | None = None,
    ) -> tuple[bool, int, str | None]:
        """Atomically evaluate sliding-window rules and record timestamps if allowed.

        Args:
            check_rules: Sequence of ``(key, max_requests, window_seconds)``.
                Each rule counts timestamps strictly greater than ``now - window_seconds``.
            record_keys: Keys to append ``now`` to when all rules pass.
            now: Current timestamp in seconds.
            inclusive_limit: When False, blocks when ``count >= max_requests``.
                When True, blocks when ``count > max_requests``.
            retention_window: Optional TTL (seconds) for newly recorded rows.

        Returns:
            ``(allowed, retry_after_seconds, violated_key)``
        """

    @abstractmethod
    def record(self, key: str, max_requests: int, window_seconds: float, now: float) -> None:
        """Record a timestamp against ``key`` if its window count is below ``max_requests``."""

    @abstractmethod
    def count(self, key: str, cutoff: float) -> int:
        """Return the number of timestamps strictly greater than ``cutoff`` for ``key``."""

    @abstractmethod
    def delete(self, *keys: str) -> None:
        """Delete all timestamps for the given keys."""

    @abstractmethod
    def clear(self) -> None:
        """Delete all stored rate-limit entries."""

    @abstractmethod
    def clear_namespace(self, prefix: str) -> None:
        """Delete stored entries whose keys start with ``prefix``."""


class MemoryRateLimitStore(RateLimitStore):
    """Thread-safe, bounded LRU in-memory sliding-window store."""

    def __init__(
        self,
        max_keys: int = DEFAULT_MAX_KEYS,
        cleanup_interval_seconds: float = 60.0,
        window_resolver=None,
    ):
        self._max_keys = max(1, int(max_keys))
        self._cleanup_interval = max(1.0, float(cleanup_interval_seconds))
        self._window_resolver = window_resolver
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._last_cleanup: float | None = None

    def _prune_deque(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _resolve_window(self, key: str, cache: dict[str, float]) -> float:
        if self._window_resolver is None:
            return 3600.0
        cached = cache.get(key)
        if cached is not None:
            return cached
        resolved = float(self._window_resolver(key))
        cache[key] = resolved
        return resolved

    def _cleanup_expired(self, now: float, max_probe: int = 256) -> None:
        window_cache: dict[str, float] = {}
        expired_keys: list[str] = []
        for idx, (key, dq) in enumerate(self._buckets.items()):
            if idx >= max_probe:
                break
            window_sec = self._resolve_window(key, window_cache)
            if not dq or dq[-1] <= now - window_sec:
                expired_keys.append(key)
        for key in expired_keys:
            self._buckets.pop(key, None)

    def _enforce_bound(self, now: float) -> None:
        if len(self._buckets) <= self._max_keys:
            return
        self._cleanup_expired(now, max_probe=min(len(self._buckets), 64))
        while len(self._buckets) > self._max_keys:
            self._buckets.popitem(last=False)

    def check_and_record(
        self,
        check_rules: list[tuple[str, int, float]],
        record_keys: list[str],
        now: float,
        *,
        inclusive_limit: bool = False,
        retention_window: float | None = None,
    ) -> tuple[bool, int, str | None]:
        if not check_rules:
            return True, 0, None

        max_windows: dict[str, float] = {}
        for key, _, window_sec in check_rules:
            prev = max_windows.get(key, 0.0)
            if window_sec > prev:
                max_windows[key] = float(window_sec)

        with self._lock:
            # Prune expired timestamps per checked key using its largest active window.
            for key, max_win in max_windows.items():
                dq = self._buckets.get(key)
                if dq is not None:
                    self._prune_deque(dq, now - max_win)
                    if not dq:
                        self._buckets.pop(key, None)

            retry_after = 0
            violated_key: str | None = None
            for key, max_requests, window_sec in check_rules:
                dq = self._buckets.get(key)
                if not dq:
                    continue
                cutoff = now - float(window_sec)
                if len(max_windows) == 1 or max_windows[key] == float(window_sec):
                    active = list(dq)
                else:
                    active = [ts for ts in dq if ts > cutoff]
                exceeded = (
                    len(active) > max_requests
                    if inclusive_limit
                    else len(active) >= max_requests
                )
                if exceeded:
                    wait = _compute_retry_after(
                        active, max_requests, float(window_sec), now, inclusive_limit
                    )
                    if wait > retry_after:
                        retry_after = wait
                        violated_key = key

            if retry_after > 0:
                for key in max_windows:
                    if key in self._buckets:
                        self._buckets.move_to_end(key)
                return False, retry_after, violated_key

            seen_record: set[str] = set()
            for key in record_keys:
                if key in seen_record:
                    continue
                seen_record.add(key)
                dq = self._buckets.get(key)
                if dq is None:
                    dq = deque()
                    self._buckets[key] = dq
                dq.append(now)
                self._buckets.move_to_end(key)

            if self._last_cleanup is None:
                self._last_cleanup = now
            elif now - self._last_cleanup >= self._cleanup_interval:
                self._cleanup_expired(now, max_probe=256)
                self._last_cleanup = now

            self._enforce_bound(now)
            return True, 0, None

    def record(self, key: str, max_requests: int, window_seconds: float, now: float) -> None:
        cutoff = now - float(window_seconds)
        with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                dq = deque()
                self._buckets[key] = dq
            else:
                self._prune_deque(dq, cutoff)
            if len(dq) < max_requests:
                dq.append(now)
            self._buckets.move_to_end(key)
            self._enforce_bound(now)

    def count(self, key: str, cutoff: float) -> int:
        with self._lock:
            dq = self._buckets.get(key)
            if not dq:
                return 0
            return sum(1 for ts in dq if ts > cutoff)

    def delete(self, *keys: str) -> None:
        with self._lock:
            for key in keys:
                self._buckets.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._last_cleanup = None

    def clear_namespace(self, prefix: str) -> None:
        with self._lock:
            for key in [key for key in self._buckets if key.startswith(prefix)]:
                self._buckets.pop(key, None)


class SQLiteRateLimitStore(RateLimitStore):
    """Transactional SQLite sliding-window store safe across threads and workers.

    Uses WAL mode and ``BEGIN IMMEDIATE`` transactions so concurrent workers
    serialize check-and-insert operations atomically without external services.
    """

    def __init__(
        self,
        db_path: str,
        cleanup_interval_seconds: float = 60.0,
        cleanup_every_n: int = 200,
    ):
        self.db_path = db_path
        self._cleanup_interval = max(1.0, float(cleanup_interval_seconds))
        self._cleanup_every_n = max(1, int(cleanup_every_n))
        self._lock = threading.Lock()
        self._last_cleanup: float | None = None
        self._ops_since_cleanup = 0
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=BUSY_TIMEOUT_MS / 1000,
            isolation_level=None,
        )
        conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
        return conn

    def _ensure_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS rate_limit_entries (
                        bucket_key TEXT NOT NULL,
                        ts REAL NOT NULL,
                        expires_at REAL NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_rate_limit_key_ts "
                    "ON rate_limit_entries(bucket_key, ts)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_rate_limit_expires_at "
                    "ON rate_limit_entries(expires_at)"
                )
            finally:
                conn.close()

    def _run_write_txn(self, operation):
        """Execute ``operation(conn)`` inside ``BEGIN IMMEDIATE`` with busy retry."""
        max_attempts = 5
        for attempt in range(max_attempts):
            conn = self._connect()
            in_txn = False
            try:
                conn.execute("BEGIN IMMEDIATE")
                in_txn = True
                result = operation(conn)
                conn.execute("COMMIT")
                in_txn = False
                return result
            except sqlite3.OperationalError as exc:
                if in_txn:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt + 1 < max_attempts:
                    time.sleep(0.01 * (attempt + 1))
                    continue
                raise
            except Exception:
                if in_txn:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise
            finally:
                conn.close()

    def _maybe_prune_global(self, conn: sqlite3.Connection, now: float) -> None:
        self._ops_since_cleanup += 1
        should_prune = self._ops_since_cleanup >= self._cleanup_every_n
        if self._last_cleanup is None:
            self._last_cleanup = now
        elif now - self._last_cleanup >= self._cleanup_interval:
            should_prune = True

        if should_prune:
            conn.execute("DELETE FROM rate_limit_entries WHERE expires_at <= ?", (now,))
            self._last_cleanup = now
            self._ops_since_cleanup = 0

    def prune_expired(self, now: float) -> int:
        """Delete all expired rows from ``rate_limit_entries`` and return deleted count."""
        with self._lock:
            def _op(conn):
                cur = conn.execute(
                    "DELETE FROM rate_limit_entries WHERE expires_at <= ?", (now,)
                )
                self._last_cleanup = now
                self._ops_since_cleanup = 0
                return cur.rowcount

            return self._run_write_txn(_op)

    def check_and_record(
        self,
        check_rules: list[tuple[str, int, float]],
        record_keys: list[str],
        now: float,
        *,
        inclusive_limit: bool = False,
        retention_window: float | None = None,
    ) -> tuple[bool, int, str | None]:
        if not check_rules:
            return True, 0, None

        max_windows: dict[str, float] = {}
        for key, _, window_sec in check_rules:
            prev = max_windows.get(key, 0.0)
            if window_sec > prev:
                max_windows[key] = float(window_sec)

        global_retention = (
            float(retention_window)
            if retention_window is not None
            else max(max_windows.values())
        )

        with self._lock:
            def _op(conn):
                rows_by_key: dict[str, list[float]] = {}
                for key, max_win in max_windows.items():
                    cutoff = now - max_win
                    conn.execute(
                        "DELETE FROM rate_limit_entries "
                        "WHERE bucket_key = ? AND expires_at <= ? AND ts <= ?",
                        (key, now, cutoff),
                    )
                    cur = conn.execute(
                        "SELECT ts FROM rate_limit_entries "
                        "WHERE bucket_key = ? AND ts > ? ORDER BY ts ASC",
                        (key, cutoff),
                    )
                    rows_by_key[key] = [float(r[0]) for r in cur.fetchall()]

                retry_after = 0
                violated_key: str | None = None
                for key, max_requests, window_sec in check_rules:
                    win = float(window_sec)
                    all_ts = rows_by_key.get(key, [])
                    if max_windows[key] == win:
                        active = all_ts
                    else:
                        cutoff = now - win
                        active = [ts for ts in all_ts if ts > cutoff]
                    exceeded = (
                        len(active) > max_requests
                        if inclusive_limit
                        else len(active) >= max_requests
                    )
                    if exceeded:
                        wait = _compute_retry_after(
                            active, max_requests, win, now, inclusive_limit
                        )
                        if wait > retry_after:
                            retry_after = wait
                            violated_key = key

                if retry_after > 0:
                    self._maybe_prune_global(conn, now)
                    return False, retry_after, violated_key

                seen_record: set[str] = set()
                insert_rows: list[tuple[str, float, float]] = []
                for key in record_keys:
                    if key in seen_record:
                        continue
                    seen_record.add(key)
                    ttl = max(global_retention, max_windows.get(key, global_retention))
                    insert_rows.append((key, now, now + ttl))

                if insert_rows:
                    conn.executemany(
                        "INSERT INTO rate_limit_entries (bucket_key, ts, expires_at) "
                        "VALUES (?, ?, ?)",
                        insert_rows,
                    )

                self._maybe_prune_global(conn, now)
                return True, 0, None

            return self._run_write_txn(_op)

    def record(self, key: str, max_requests: int, window_seconds: float, now: float) -> None:
        win = float(window_seconds)
        cutoff = now - win
        with self._lock:
            def _op(conn):
                conn.execute(
                    "DELETE FROM rate_limit_entries "
                    "WHERE bucket_key = ? AND expires_at <= ? AND ts <= ?",
                    (key, now, cutoff),
                )
                cur = conn.execute(
                    "SELECT COUNT(*) FROM rate_limit_entries "
                    "WHERE bucket_key = ? AND ts > ?",
                    (key, cutoff),
                )
                current = int(cur.fetchone()[0])
                if current < max_requests:
                    conn.execute(
                        "INSERT INTO rate_limit_entries (bucket_key, ts, expires_at) "
                        "VALUES (?, ?, ?)",
                        (key, now, now + win),
                    )
                self._maybe_prune_global(conn, now)

            self._run_write_txn(_op)

    def count(self, key: str, cutoff: float) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "SELECT COUNT(*) FROM rate_limit_entries "
                    "WHERE bucket_key = ? AND ts > ?",
                    (key, cutoff),
                )
                return int(cur.fetchone()[0])
            finally:
                conn.close()

    def delete(self, *keys: str) -> None:
        if not keys:
            return
        placeholders = ", ".join("?" for _ in keys)
        with self._lock:
            def _op(conn):
                conn.execute(
                    f"DELETE FROM rate_limit_entries WHERE bucket_key IN ({placeholders})",
                    list(keys),
                )

            self._run_write_txn(_op)

    def clear(self) -> None:
        with self._lock:
            def _op(conn):
                conn.execute("DELETE FROM rate_limit_entries")
                self._last_cleanup = None
                self._ops_since_cleanup = 0

            self._run_write_txn(_op)

    def clear_namespace(self, prefix: str) -> None:
        with self._lock:
            def _op(conn):
                conn.execute(
                    "DELETE FROM rate_limit_entries "
                    "WHERE substr(bucket_key, 1, ?) = ?",
                    (len(prefix), prefix),
                )

            self._run_write_txn(_op)


_REDIS_CHECK_AND_RECORD_LUA = """
local now = tonumber(ARGV[1])
local inclusive = tonumber(ARGV[2])
local retention = tonumber(ARGV[3])
local member = ARGV[4]
local num_rules = tonumber(ARGV[5])
local arg_idx = 6

local max_retry = 0
local violated_idx = 0

for i = 1, num_rules do
    local key_idx = tonumber(ARGV[arg_idx])
    local max_req = tonumber(ARGV[arg_idx + 1])
    local window = tonumber(ARGV[arg_idx + 2])
    arg_idx = arg_idx + 3

    local key = KEYS[key_idx]
    local cutoff = now - window
    redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
    local cnt = redis.call('ZCOUNT', key, '(' .. cutoff, '+inf')
    local exceeded = false
    if inclusive == 1 then
        exceeded = cnt > max_req
    else
        exceeded = cnt >= max_req
    end
    if exceeded then
        local threshold = max_req
        if inclusive == 1 then
            threshold = max_req + 1
        end
        local offset = cnt - threshold
        if offset < 0 then offset = 0 end
        local oldest = redis.call('ZRANGEBYSCORE', key, '(' .. cutoff, '+inf', 'WITHSCORES', 'LIMIT', offset, 1)
        local retry = 1
        if #oldest >= 2 then
            retry = math.max(1, math.ceil(tonumber(oldest[2]) + window - now))
        end
        if retry > max_retry then
            max_retry = retry
            violated_idx = key_idx
        end
    end
end

if max_retry > 0 then
    return {0, max_retry, violated_idx}
end

local num_record = tonumber(ARGV[arg_idx])
arg_idx = arg_idx + 1
local ttl_ms = math.max(1000, math.ceil(retention * 1000))
for i = 1, num_record do
    local key_idx = tonumber(ARGV[arg_idx])
    arg_idx = arg_idx + 1
    local key = KEYS[key_idx]
    redis.call('ZADD', key, now, member)
    redis.call('PEXPIRE', key, ttl_ms)
end

return {1, 0, 0}
"""

_REDIS_RECORD_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local max_req = tonumber(ARGV[2])
local window = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now - window
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local cnt = redis.call('ZCOUNT', key, '(' .. cutoff, '+inf')
if cnt < max_req then
    redis.call('ZADD', key, now, member)
    redis.call('PEXPIRE', key, math.max(1000, math.ceil(window * 1000)))
    return 1
end
return 0
"""


class RedisRateLimitStore(RateLimitStore):
    """Atomic Redis sorted-set sliding-window store using Lua scripts.

    The ``redis`` package is imported lazily so local installs do not require it
    unless ``RATE_LIMIT_BACKEND=redis`` is enabled.
    """

    def __init__(
        self,
        url: str | None = None,
        *,
        client=None,
        key_prefix: str = "sli:rl:",
    ):
        self._key_prefix = key_prefix
        if client is not None:
            self._client = client
            return

        resolved_url = (url or "").strip()
        if not resolved_url:
            raise ValueError(
                "Redis rate-limit backend requires RATE_LIMIT_STORAGE_URL or REDIS_URL to be configured."
            )

        try:
            import redis  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "Redis rate-limit backend requires the 'redis' package to be installed (pip install redis)."
            ) from exc

        self._client = redis.from_url(resolved_url)

    def _prefixed(self, key: str) -> str:
        return f"{self._key_prefix}{key}"

    def check_and_record(
        self,
        check_rules: list[tuple[str, int, float]],
        record_keys: list[str],
        now: float,
        *,
        inclusive_limit: bool = False,
        retention_window: float | None = None,
    ) -> tuple[bool, int, str | None]:
        if not check_rules:
            return True, 0, None

        unique_keys: list[str] = []
        key_to_idx: dict[str, int] = {}
        for key, _, _ in check_rules:
            if key not in key_to_idx:
                unique_keys.append(key)
                key_to_idx[key] = len(unique_keys)
        for key in record_keys:
            if key not in key_to_idx:
                unique_keys.append(key)
                key_to_idx[key] = len(unique_keys)

        retention = (
            float(retention_window)
            if retention_window is not None
            else max(float(w) for _, _, w in check_rules)
        )
        member = f"{now}:{uuid.uuid4().hex}"
        redis_keys = [self._prefixed(k) for k in unique_keys]
        args: list[object] = [
            now,
            1 if inclusive_limit else 0,
            retention,
            member,
            len(check_rules),
        ]
        for key, max_req, window_sec in check_rules:
            args.extend([key_to_idx[key], int(max_req), float(window_sec)])

        dedup_record_indices: list[int] = []
        seen: set[str] = set()
        for key in record_keys:
            if key not in seen:
                seen.add(key)
                dedup_record_indices.append(key_to_idx[key])
        args.append(len(dedup_record_indices))
        args.extend(dedup_record_indices)

        result = self._client.eval(_REDIS_CHECK_AND_RECORD_LUA, len(redis_keys), *redis_keys, *args)
        allowed = bool(int(result[0]))
        retry_after = int(result[1])
        violated_idx = int(result[2])
        violated_key = unique_keys[violated_idx - 1] if violated_idx > 0 else None
        return allowed, retry_after, violated_key

    def record(self, key: str, max_requests: int, window_seconds: float, now: float) -> None:
        member = f"{now}:{uuid.uuid4().hex}"
        self._client.eval(
            _REDIS_RECORD_LUA,
            1,
            self._prefixed(key),
            now,
            int(max_requests),
            float(window_seconds),
            member,
        )

    def count(self, key: str, cutoff: float) -> int:
        return int(self._client.zcount(self._prefixed(key), f"({cutoff}", "+inf"))

    def delete(self, *keys: str) -> None:
        if not keys:
            return
        self._client.delete(*[self._prefixed(k) for k in keys])

    def clear(self) -> None:
        pattern = f"{self._key_prefix}*"
        batch: list = []
        for k in self._client.scan_iter(match=pattern):
            batch.append(k)
            if len(batch) >= 200:
                self._client.delete(*batch)
                batch.clear()
        if batch:
            self._client.delete(*batch)

    def clear_namespace(self, prefix: str) -> None:
        pattern = f"{self._key_prefix}{prefix}*"
        batch: list = []
        for key in self._client.scan_iter(match=pattern):
            batch.append(key)
            if len(batch) >= 200:
                self._client.delete(*batch)
                batch.clear()
        if batch:
            self._client.delete(*batch)


def _resolve_backend_name(backend: str | None) -> str:
    if backend is not None and backend.strip():
        resolved = backend.strip().lower()
    elif has_app_context() and current_app.config.get("RATE_LIMIT_BACKEND"):
        resolved = str(current_app.config.get("RATE_LIMIT_BACKEND")).strip().lower()
    elif os.environ.get("RATE_LIMIT_BACKEND"):
        resolved = os.environ["RATE_LIMIT_BACKEND"].strip().lower()
    else:
        resolved = (getattr(config, "RATE_LIMIT_BACKEND", None) or "sqlite").strip().lower()

    if resolved not in SUPPORTED_RATE_LIMIT_BACKENDS:
        raise ValueError(
            f"Unsupported RATE_LIMIT_BACKEND: {resolved!r}. "
            f"Expected one of: {', '.join(SUPPORTED_RATE_LIMIT_BACKENDS)}."
        )
    return resolved


def _resolve_redis_url(redis_url: str | None) -> str:
    if redis_url is not None and redis_url.strip():
        return redis_url.strip()
    if has_app_context():
        app_url = current_app.config.get("RATE_LIMIT_STORAGE_URL") or current_app.config.get("REDIS_URL")
        if app_url:
            return str(app_url).strip()
    env_url = os.environ.get("RATE_LIMIT_STORAGE_URL") or os.environ.get("REDIS_URL")
    if env_url:
        return env_url.strip()
    return (getattr(config, "RATE_LIMIT_STORAGE_URL", "") or "").strip()


def create_rate_limit_store(
    backend: str | None = None,
    *,
    db_path: str | None = None,
    redis_url: str | None = None,
    redis_client=None,
    max_keys: int = DEFAULT_MAX_KEYS,
    cleanup_interval_seconds: float = 60.0,
    key_prefix: str = "sli:rl:",
    window_resolver=None,
) -> RateLimitStore:
    """Instantiate the configured ``RateLimitStore`` backend."""
    resolved = _resolve_backend_name(backend)
    if resolved == "memory":
        return MemoryRateLimitStore(
            max_keys=max_keys,
            cleanup_interval_seconds=cleanup_interval_seconds,
            window_resolver=window_resolver,
        )
    if resolved == "sqlite":
        target_db = db_path if db_path is not None else config.DATABASE
        if not target_db or target_db == ":memory:":
            return MemoryRateLimitStore(
                max_keys=max_keys,
                cleanup_interval_seconds=cleanup_interval_seconds,
                window_resolver=window_resolver,
            )
        return SQLiteRateLimitStore(
            target_db,
            cleanup_interval_seconds=cleanup_interval_seconds,
        )
    return RedisRateLimitStore(
        _resolve_redis_url(redis_url),
        client=redis_client,
        key_prefix=key_prefix,
    )


class AuthRateLimiter:
    """Thread-safe sliding-window rate limiter for auth and contact endpoints."""

    def __init__(
        self,
        limits: dict[str, tuple[int, int]] | None = None,
        max_keys: int | None = None,
        clock=None,
        *,
        backend: str | None = None,
        db_path: str | None = None,
        redis_url: str | None = None,
        store: RateLimitStore | None = None,
        cleanup_interval_seconds: float = 60.0,
    ):
        self._base_limits = dict(DEFAULT_AUTH_RATE_LIMITS)
        if limits:
            self._base_limits.update(limits)

        env_max = _parse_positive_int(os.environ.get("AUTH_RATE_LIMIT_MAX_KEYS"), DEFAULT_MAX_KEYS)
        resolved_max = max_keys if max_keys is not None else env_max
        self._max_keys = max(10, resolved_max)

        if store is not None:
            self._store = store
        else:
            self._store = create_rate_limit_store(
                backend=backend,
                db_path=db_path,
                redis_url=redis_url,
                max_keys=self._max_keys,
                cleanup_interval_seconds=cleanup_interval_seconds,
                window_resolver=self._window_for_storage_key,
            )

        if clock is not None:
            self._clock = clock
        elif isinstance(self._store, MemoryRateLimitStore):
            self._clock = time.monotonic
        else:
            # Shared stores (SQLite/Redis) require epoch wall-clock timestamps across workers.
            self._clock = time.time

        # Expose backing dict when running on MemoryRateLimitStore.
        self._buckets: OrderedDict = (
            self._store._buckets
            if isinstance(self._store, MemoryRateLimitStore)
            else OrderedDict()
        )

    @property
    def store(self) -> RateLimitStore:
        return self._store

    def _window_for_storage_key(self, storage_key: str) -> float:
        parts = storage_key.split(":", 2)
        action = parts[1] if len(parts) >= 2 and parts[0] == "auth" else ""
        rule = self._get_rule(action)
        return float(rule[1]) if rule is not None else 300.0

    def _is_bypassed(self) -> bool:
        if _env_bool("AUTH_RATE_LIMIT_BYPASS", False):
            return True
        if not _env_bool("AUTH_RATE_LIMIT_ENABLED", True):
            return True
        if has_app_context():
            if current_app.config.get("AUTH_RATE_LIMIT_BYPASS"):
                return True
            if current_app.config.get("AUTH_RATE_LIMIT_ENABLED") is False:
                return True
        return False

    def _get_rule(self, action: str) -> tuple[int, int] | None:
        base = self._base_limits.get(action)
        if has_app_context():
            app_limits = current_app.config.get("AUTH_RATE_LIMITS")
            if isinstance(app_limits, dict) and action in app_limits:
                base = app_limits[action]
        if base is None:
            return None

        default_max, default_window = base
        prefix = f"AUTH_LIMIT_{action.upper()}"
        max_req = _parse_positive_int(os.environ.get(f"{prefix}_MAX"), default_max)
        window_sec = _parse_positive_int(os.environ.get(f"{prefix}_WINDOW"), default_window)
        return max_req, window_sec

    def _account_key(self, action: str, identifier: str | None) -> tuple[str, str] | None:
        if not identifier:
            return None
        ident_norm = identifier.strip().lower()
        if not ident_norm:
            return None
        return (action, f"acct:{_hash_identifier(ident_norm)}")

    @staticmethod
    def _storage_key(action: str, key_part: str) -> str:
        return f"auth:{action}:{key_part}"

    def has_account_bucket(self, action: str, identifier: str | None) -> bool:
        """Return True if an active per-account entry currently exists for ``identifier``."""
        acct_key = self._account_key(action, identifier)
        if acct_key is None:
            return False
        rule = self._get_rule(action)
        window_sec = float(rule[1]) if rule is not None else 300.0
        cutoff = float(self._clock()) - window_sec
        return self._store.count(self._storage_key(acct_key[0], acct_key[1]), cutoff) > 0

    def check_and_record(
        self,
        action: str,
        ip_address: str,
        identifier: str | None = None,
        *,
        record_account: bool = True,
    ) -> tuple[bool, int]:
        """Check per-IP and optional per-account sliding windows.

        Returns ``(allowed, retry_after_seconds)``. Rejected attempts are not
        appended so the window resets cleanly once earlier attempts expire.
        """
        if self._is_bypassed():
            return True, 0

        rule = self._get_rule(action)
        if rule is None:
            return True, 0

        max_requests, window_seconds = rule
        if max_requests <= 0 or window_seconds <= 0:
            return True, 0

        ip_storage_key = self._storage_key(action, f"ip:{_normalize_ip_key(ip_address)}")
        acct_key = self._account_key(action, identifier)
        check_keys = [ip_storage_key]
        if acct_key is not None:
            check_keys.append(self._storage_key(acct_key[0], acct_key[1]))
        record_keys = check_keys if record_account else [ip_storage_key]

        check_rules = [(k, max_requests, float(window_seconds)) for k in check_keys]
        now = float(self._clock())
        allowed, retry_after, _ = self._store.check_and_record(
            check_rules,
            record_keys,
            now,
            inclusive_limit=False,
            retention_window=float(window_seconds),
        )
        return allowed, retry_after

    def record_account_failure(self, action: str, identifier: str | None) -> None:
        """Record a failed attempt against the hashed per-account bucket."""
        if self._is_bypassed():
            return

        rule = self._get_rule(action)
        if rule is None:
            return
        max_requests, window_seconds = rule
        if max_requests <= 0 or window_seconds <= 0:
            return

        acct_key = self._account_key(action, identifier)
        if acct_key is None:
            return

        now = float(self._clock())
        self._store.record(
            self._storage_key(acct_key[0], acct_key[1]),
            max_requests,
            float(window_seconds),
            now,
        )

    def clear_account(self, action: str, *identifiers: str | None) -> None:
        """Clear tracked per-account buckets (e.g. after successful authentication)."""
        keys = [
            self._storage_key(k[0], k[1])
            for ident in identifiers
            if (k := self._account_key(action, ident)) is not None
        ]
        if keys:
            self._store.delete(*keys)

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets."""
        self._store.clear()


def _wants_json_response() -> bool:
    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    if best == "application/json":
        return (
            request.accept_mimetypes["application/json"]
            > request.accept_mimetypes["text/html"]
        )
    return False


def enforce_auth_rate_limit(
    action: str,
    identifier: str | None = None,
    template: str | None = None,
    json_only: bool = False,
    template_context: dict | None = None,
    record_account: bool = True,
):
    """Enforce ``auth_limiter`` for the current request, returning a 429 response or None."""
    limiter = current_app.extensions.get("auth_limiter") if has_app_context() else None
    if limiter is None:
        return None

    allowed, retry_after = limiter.check_and_record(
        action,
        get_client_ip(),
        identifier=identifier,
        record_account=record_account,
    )
    if allowed:
        return None

    unit = "second" if retry_after == 1 else "seconds"
    message = f"Too many requests. Please try again in {retry_after} {unit}."
    if json_only or _wants_json_response() or not template:
        payload = (
            {"success": False, "message": message, "retry_after": retry_after}
            if json_only
            else {"error": message, "retry_after": retry_after}
        )
        resp = make_response(jsonify(payload), 429)
        resp.headers["Retry-After"] = str(retry_after)
        return resp

    flash(message, "danger")
    resp = make_response(render_template(template, **(template_context or {})), 429)
    resp.headers["Retry-After"] = str(retry_after)
    return resp


def record_auth_failure(action: str, identifier: str | None) -> None:
    """Record a failed auth attempt on the per-account bucket for ``auth_limiter``."""
    limiter = current_app.extensions.get("auth_limiter") if has_app_context() else None
    if limiter is not None:
        limiter.record_account_failure(action, identifier)


def clear_auth_account(action: str, *identifiers: str | None) -> None:
    """Clear per-account buckets on ``auth_limiter`` after authentication succeeds."""
    limiter = current_app.extensions.get("auth_limiter") if has_app_context() else None
    if limiter is not None:
        limiter.clear_account(action, *identifiers)


class ApiKeyRateLimiter:
    """Sliding-window rate limiter keyed by API key ID."""

    def __init__(
        self,
        max_requests: int | None = None,
        window_seconds: int | None = None,
        max_keys: int | None = None,
        clock=None,
        *,
        backend: str | None = None,
        db_path: str | None = None,
        redis_url: str | None = None,
        store: RateLimitStore | None = None,
        cleanup_interval_seconds: float = 60.0,
    ):
        default_max, default_window = DEFAULT_API_RATE_LIMIT
        self._default_max = max_requests if max_requests is not None else default_max
        self._default_window = window_seconds if window_seconds is not None else default_window
        env_max_keys = _parse_positive_int(
            os.environ.get("API_RATE_LIMIT_MAX_KEYS"), DEFAULT_MAX_KEYS
        )
        resolved_max_keys = max_keys if max_keys is not None else env_max_keys
        self._max_keys = max(10, resolved_max_keys)

        if store is not None:
            self._store = store
        else:
            self._store = create_rate_limit_store(
                backend=backend,
                db_path=db_path,
                redis_url=redis_url,
                max_keys=self._max_keys,
                cleanup_interval_seconds=cleanup_interval_seconds,
                window_resolver=self._window_for_storage_key,
            )

        if clock is not None:
            self._clock = clock
        elif isinstance(self._store, MemoryRateLimitStore):
            self._clock = time.monotonic
        else:
            self._clock = time.time

        self._buckets: OrderedDict = (
            self._store._buckets
            if isinstance(self._store, MemoryRateLimitStore)
            else OrderedDict()
        )

    @property
    def store(self) -> RateLimitStore:
        return self._store

    def _is_bypassed(self) -> bool:
        if _env_bool("API_RATE_LIMIT_BYPASS", False):
            return True
        if not _env_bool("API_RATE_LIMIT_ENABLED", True):
            return True
        if has_app_context():
            if current_app.config.get("API_RATE_LIMIT_BYPASS"):
                return True
            if current_app.config.get("API_RATE_LIMIT_ENABLED") is False:
                return True
        return False

    def _get_rule(self) -> tuple[int, int]:
        max_req = self._default_max
        window_sec = self._default_window
        if has_app_context():
            cfg_max = current_app.config.get("API_RATE_LIMIT_MAX")
            if cfg_max is not None:
                max_req = _parse_positive_int(str(cfg_max), max_req)
            cfg_win = current_app.config.get("API_RATE_LIMIT_WINDOW")
            if cfg_win is not None:
                window_sec = _parse_positive_int(str(cfg_win), window_sec)
        max_req = _parse_positive_int(os.environ.get("API_RATE_LIMIT_MAX"), max_req)
        window_sec = _parse_positive_int(os.environ.get("API_RATE_LIMIT_WINDOW"), window_sec)
        return max_req, window_sec

    def _window_for_storage_key(self, storage_key: str) -> float:
        return float(self._get_rule()[1])

    def check_and_record(self, key_id: int | str) -> tuple[bool, int, int, int]:
        """Check and record one request for ``key_id``.

        Returns ``(allowed, limit, remaining, retry_after_seconds)``.
        Rejected requests are not recorded so the window resets cleanly.
        """
        max_requests, window_seconds = self._get_rule()
        if self._is_bypassed() or max_requests <= 0 or window_seconds <= 0:
            return True, max_requests, max_requests, 0

        now = float(self._clock())
        storage_key = f"api:{key_id}"
        allowed, retry_after, _ = self._store.check_and_record(
            [(storage_key, max_requests, float(window_seconds))],
            [storage_key],
            now,
            retention_window=float(window_seconds),
        )
        if not allowed:
            return False, max_requests, 0, retry_after

        remaining = max(
            0,
            max_requests - self._store.count(storage_key, now - window_seconds),
        )
        return True, max_requests, remaining, 0

    def reset(self) -> None:
        """Clear all tracked API key rate-limit buckets."""
        self._store.clear_namespace("api:")

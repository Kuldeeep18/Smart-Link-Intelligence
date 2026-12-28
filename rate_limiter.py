"""
Smart Link Intelligence - Sliding-Window Rate Limiter for Auth & Public Forms.

Note on multi-worker deployments:
    Like ``DDoSProtection``, ``AuthRateLimiter`` stores sliding-window timestamps
    in per-process memory protected by ``threading.Lock``. When deploying behind
    multiple Gunicorn/WSGI workers, each worker maintains independent counters
    unless backed by an external shared store (e.g. Redis).
"""

from collections import OrderedDict, deque
import hashlib
import math
import os
import threading
import time
from flask import current_app, flash, has_app_context, jsonify, make_response, render_template, request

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


class AuthRateLimiter:
    """Thread-safe, bounded sliding-window rate limiter for auth and contact endpoints."""

    def __init__(
        self,
        limits: dict[str, tuple[int, int]] | None = None,
        max_keys: int | None = None,
        clock=None,
    ):
        self._base_limits = dict(DEFAULT_AUTH_RATE_LIMITS)
        if limits:
            self._base_limits.update(limits)

        env_max = _parse_positive_int(os.environ.get("AUTH_RATE_LIMIT_MAX_KEYS"), DEFAULT_MAX_KEYS)
        resolved_max = max_keys if max_keys is not None else env_max
        self._max_keys = max(10, resolved_max)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._buckets: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()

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

    def _prune_bucket(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _account_key(self, action: str, identifier: str | None) -> tuple[str, str] | None:
        if not identifier:
            return None
        ident_norm = identifier.strip().lower()
        if not ident_norm:
            return None
        return (action, f"acct:{_hash_identifier(ident_norm)}")

    def _enforce_memory_bound(self, now: float) -> None:
        if len(self._buckets) <= self._max_keys:
            return

        # Opportunistically expire a bounded head slice using effective per-action
        # rule windows (OrderedDict is maintained in LRU order), avoiding an O(N) scan.
        rule_windows: dict[str, int] = {}
        max_probe = min(len(self._buckets), 64)
        expired_keys: list[tuple[str, str]] = []
        for idx, (key, dq) in enumerate(self._buckets.items()):
            if idx >= max_probe:
                break
            action = key[0]
            window_sec = rule_windows.get(action)
            if window_sec is None:
                rule = self._get_rule(action)
                window_sec = rule[1] if rule else 300
                rule_windows[action] = window_sec
            if not dq or dq[-1] <= now - window_sec:
                expired_keys.append(key)

        for key in expired_keys:
            self._buckets.pop(key, None)

        # LRU eviction if still over max_keys.
        while len(self._buckets) > self._max_keys:
            self._buckets.popitem(last=False)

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

        ip_key = (action, f"ip:{_normalize_ip_key(ip_address)}")
        acct_key = self._account_key(action, identifier)
        check_keys = [ip_key] + ([acct_key] if acct_key is not None else [])
        record_keys = check_keys if record_account else [ip_key]

        now = float(self._clock())
        cutoff = now - window_seconds

        with self._lock:
            retry_after = 0
            for key in check_keys:
                dq = self._buckets.get(key)
                if dq is not None:
                    self._prune_bucket(dq, cutoff)
                    if not dq:
                        self._buckets.pop(key, None)
                    elif len(dq) >= max_requests:
                        wait = max(1, int(math.ceil(dq[0] + window_seconds - now)))
                        retry_after = max(retry_after, wait)

            if retry_after > 0:
                return False, retry_after

            for key in record_keys:
                dq = self._buckets.get(key)
                if dq is None:
                    dq = deque()
                    self._buckets[key] = dq
                dq.append(now)
                self._buckets.move_to_end(key)

            self._enforce_memory_bound(now)
            return True, 0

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
        cutoff = now - window_seconds

        with self._lock:
            dq = self._buckets.get(acct_key)
            if dq is None:
                dq = deque()
                self._buckets[acct_key] = dq
            else:
                self._prune_bucket(dq, cutoff)
            if len(dq) < max_requests:
                dq.append(now)
            self._buckets.move_to_end(acct_key)
            self._enforce_memory_bound(now)

    def clear_account(self, action: str, *identifiers: str | None) -> None:
        """Clear tracked per-account buckets (e.g. after successful authentication)."""
        keys = [k for ident in identifiers if (k := self._account_key(action, ident)) is not None]
        if not keys:
            return
        with self._lock:
            for key in keys:
                self._buckets.pop(key, None)

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets."""
        with self._lock:
            self._buckets.clear()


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
    """Thread-safe, bounded sliding-window rate limiter keyed by API key ID.

    Like ``AuthRateLimiter``, buckets live in per-process memory protected by a
    ``threading.Lock``. Multi-worker deployments need a shared store (e.g. Redis)
    for globally enforced quotas.
    """

    def __init__(
        self,
        max_requests: int | None = None,
        window_seconds: int | None = None,
        max_keys: int | None = None,
        clock=None,
    ):
        default_max, default_window = DEFAULT_API_RATE_LIMIT
        self._default_max = max_requests if max_requests is not None else default_max
        self._default_window = window_seconds if window_seconds is not None else default_window
        env_max_keys = _parse_positive_int(
            os.environ.get("API_RATE_LIMIT_MAX_KEYS"), DEFAULT_MAX_KEYS
        )
        resolved_max_keys = max_keys if max_keys is not None else env_max_keys
        self._max_keys = max(10, resolved_max_keys)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._buckets: OrderedDict[int | str, deque[float]] = OrderedDict()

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

    def _enforce_memory_bound(self, now: float, window_sec: int) -> None:
        if len(self._buckets) <= self._max_keys:
            return
        cutoff = now - window_sec
        max_probe = min(len(self._buckets), 64)
        expired_keys: list[int | str] = []
        for idx, (key, dq) in enumerate(self._buckets.items()):
            if idx >= max_probe:
                break
            if not dq or dq[-1] <= cutoff:
                expired_keys.append(key)
        for key in expired_keys:
            self._buckets.pop(key, None)
        while len(self._buckets) > self._max_keys:
            self._buckets.popitem(last=False)

    def check_and_record(self, key_id: int | str) -> tuple[bool, int, int, int]:
        """Check and record one request for ``key_id``.

        Returns ``(allowed, limit, remaining, retry_after_seconds)``.
        Rejected requests are not recorded so the window resets cleanly.
        """
        max_requests, window_seconds = self._get_rule()
        if self._is_bypassed() or max_requests <= 0 or window_seconds <= 0:
            return True, max_requests, max_requests, 0

        now = float(self._clock())
        cutoff = now - window_seconds

        with self._lock:
            dq = self._buckets.get(key_id)
            if dq is not None:
                while dq and dq[0] <= cutoff:
                    dq.popleft()
                if not dq:
                    self._buckets.pop(key_id, None)
                    dq = None

            if dq is not None and len(dq) >= max_requests:
                retry_after = max(1, int(math.ceil(dq[0] + window_seconds - now)))
                return False, max_requests, 0, retry_after

            if dq is None:
                dq = deque()
                self._buckets[key_id] = dq
            dq.append(now)
            self._buckets.move_to_end(key_id)
            remaining = max(0, max_requests - len(dq))
            self._enforce_memory_bound(now, window_seconds)
            return True, max_requests, remaining, 0

    def reset(self) -> None:
        """Clear all tracked API key rate-limit buckets."""
        with self._lock:
            self._buckets.clear()

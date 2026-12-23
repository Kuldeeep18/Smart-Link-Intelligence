"""
Smart Link Intelligence - Sliding-Window Rate Limiter for Auth & Public Forms.

Note on multi-worker deployments:
    Like ``DDoSProtection``, ``AuthRateLimiter`` stores sliding-window timestamps
    in per-process memory protected by ``threading.Lock``. When deploying behind
    multiple Gunicorn/WSGI workers, each worker maintains independent counters
    unless backed by an external shared store (e.g. Redis).
"""

from collections import OrderedDict, deque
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
}

DEFAULT_MAX_KEYS = 10_000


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

    def _enforce_memory_bound(self, now: float) -> None:
        if len(self._buckets) <= self._max_keys:
            return

        # First pass: drop buckets whose latest timestamp is expired relative to their action window.
        expired_keys = []
        for key, dq in self._buckets.items():
            action = key[0]
            rule = self._base_limits.get(action)
            window_sec = rule[1] if rule else 300
            if not dq or dq[-1] <= now - window_sec:
                expired_keys.append(key)
        for key in expired_keys:
            self._buckets.pop(key, None)

        # Second pass: LRU eviction if still over max_keys.
        while len(self._buckets) > self._max_keys:
            self._buckets.popitem(last=False)

    def check_and_record(
        self,
        action: str,
        ip_address: str,
        identifier: str | None = None,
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

        ip_norm = (ip_address or "unknown").strip() or "unknown"
        keys = [(action, f"ip:{ip_norm}")]
        if identifier:
            ident_norm = identifier.strip().lower()
            if ident_norm:
                keys.append((action, f"acct:{ident_norm}"))

        now = float(self._clock())
        cutoff = now - window_seconds

        with self._lock:
            retry_after = 0
            for key in keys:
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

            for key in keys:
                dq = self._buckets.get(key)
                if dq is None:
                    dq = deque()
                    self._buckets[key] = dq
                dq.append(now)
                self._buckets.move_to_end(key)

            self._enforce_memory_bound(now)
            return True, 0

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
):
    """Enforce ``auth_limiter`` for the current request, returning a 429 response or None."""
    limiter = current_app.extensions.get("auth_limiter") if has_app_context() else None
    if limiter is None:
        return None

    allowed, retry_after = limiter.check_and_record(
        action,
        get_client_ip(),
        identifier=identifier,
    )
    if allowed:
        return None

    message = f"Too many requests. Please try again in {retry_after} seconds."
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

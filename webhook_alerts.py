"""SSRF-validated, HMAC-signed webhook alerts for Elite Pro DDoS events (#97)."""

from __future__ import annotations

import base64
import binascii
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import secrets
import socket
import ssl
import threading
import time
from urllib.parse import urljoin, urlsplit, urlunsplit
import uuid

import config
from database import connect_db, get_user_webhook_delivery_config
from utils import _is_non_public_ip, get_effective_tier, utcnow

logger = logging.getLogger(__name__)

ENVELOPE_PREFIX = "enc:v1:"
ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_PORTS = frozenset({80, 443})
BLOCKED_HOSTNAMES = frozenset({"localhost", "localhost.localdomain"})
BLOCKED_HOSTNAME_SUFFIXES = (".localhost", ".local", ".internal")

# Non-global / transition IPv4 & IPv6 ranges explicitly rejected even if a
# platform's stdlib ipaddress flags them inconsistently across Python versions.
BLOCKED_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),   # RFC 6598 CGNAT
    ipaddress.ip_network("198.18.0.0/15"),   # RFC 2544 benchmarking
    ipaddress.ip_network("64:ff9b::/96"),    # RFC 6052 NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),  # RFC 8215 NAT64 local-use prefix
    ipaddress.ip_network("2002::/16"),       # RFC 3056 6to4
    ipaddress.ip_network("2001::/32"),       # RFC 4380 Teredo
)

MAX_URL_LENGTH = 2048
MAX_RESPONSE_BYTES = 4096
MAX_REDIRECTS = 3
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_RETRIES = 1
RETRY_BACKOFF_SECONDS = 0.25

DEDUP_COOLDOWN_SECONDS = 60.0
MAX_DEDUP_ENTRIES = 512
MAX_PENDING_TASKS = 32
_EXECUTOR_WORKERS = 2

_NONCE_LEN = 16
_TAG_LEN = 32

_DEDUP_LOCK = threading.Lock()
_DEDUP_CACHE: OrderedDict[tuple[int, str], float] = OrderedDict()
_PENDING_SLOTS = threading.BoundedSemaphore(MAX_PENDING_TASKS)
_EXECUTOR = ThreadPoolExecutor(
    max_workers=_EXECUTOR_WORKERS,
    thread_name_prefix="sli-webhook",
)


class WebhookValidationError(ValueError):
    """Raised when a webhook URL or target IP fails safety validation."""


class WebhookEncryptionKeyError(RuntimeError):
    """Raised when no real encryption key is configured for webhook secrets."""


class _WebhookNonTransientError(RuntimeError):
    """Raised for permanent delivery errors that must not be retried."""


def get_encryption_master_key() -> bytes:
    """Return a 32-byte master key from WEBHOOK_ENCRYPTION_KEY or non-default FLASK_SECRET.

    Fails closed rather than falling back to config.DEFAULT_FLASK_SECRET.
    """
    explicit = os.environ.get("WEBHOOK_ENCRYPTION_KEY", "").strip()
    if explicit:
        return hashlib.sha256(explicit.encode("utf-8")).digest()

    flask_secret = os.environ.get("FLASK_SECRET", "").strip()
    if flask_secret and not config.is_default_secret(flask_secret):
        return hashlib.sha256(flask_secret.encode("utf-8")).digest()

    raise WebhookEncryptionKeyError(
        "WEBHOOK_ENCRYPTION_KEY or a non-default FLASK_SECRET must be set to encrypt webhook secrets."
    )


def is_webhook_encryption_configured() -> bool:
    """Return True when a non-default key is available for webhook secret encryption."""
    try:
        get_encryption_master_key()
        return True
    except WebhookEncryptionKeyError:
        return False


def _derive_subkeys(master_key: bytes) -> tuple[bytes, bytes]:
    """Derive independent encryption and MAC subkeys from the master key."""
    enc_key = hmac.new(master_key, b"sli-webhook-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"sli-webhook-mac-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate a deterministic HMAC-SHA256 counter-mode keystream."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(
            enc_key,
            nonce + counter.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_webhook_secret(plaintext: str, *, master_key: bytes | None = None) -> str:
    """Encrypt and authenticate a webhook signing secret using separated enc/MAC subkeys."""
    if not isinstance(plaintext, str) or not plaintext:
        raise ValueError("Webhook signing secret must be a non-empty string.")
    key = get_encryption_master_key() if master_key is None else master_key
    enc_key, mac_key = _derive_subkeys(key)

    raw = plaintext.encode("utf-8")
    nonce = secrets.token_bytes(_NONCE_LEN)
    stream = _keystream(enc_key, nonce, len(raw))
    ciphertext = bytes(a ^ b for a, b in zip(raw, stream))
    tag = hmac.new(mac_key, b"v1" + nonce + ciphertext, hashlib.sha256).digest()
    encoded = base64.urlsafe_b64encode(nonce + tag + ciphertext).decode("ascii")
    return f"{ENVELOPE_PREFIX}{encoded}"


def decrypt_webhook_secret(token: str, *, master_key: bytes | None = None) -> str:
    """Decrypt and verify an enc:v1 webhook secret envelope.

    Unprefixed plaintext values are strictly rejected to prevent silent DB downgrades.
    """
    if not isinstance(token, str) or not token.startswith(ENVELOPE_PREFIX):
        raise ValueError("Invalid encrypted webhook secret format.")

    payload_b64 = token[len(ENVELOPE_PREFIX):]
    if not payload_b64:
        raise ValueError("Encrypted webhook secret payload is empty.")

    try:
        blob = base64.urlsafe_b64decode(payload_b64.encode("ascii"))
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError("Malformed base64 in encrypted webhook secret.") from exc

    if len(blob) < _NONCE_LEN + _TAG_LEN + 1:
        raise ValueError("Encrypted webhook secret payload is truncated.")

    nonce = blob[:_NONCE_LEN]
    tag = blob[_NONCE_LEN:_NONCE_LEN + _TAG_LEN]
    ciphertext = blob[_NONCE_LEN + _TAG_LEN:]

    key = get_encryption_master_key() if master_key is None else master_key
    enc_key, mac_key = _derive_subkeys(key)
    expected_tag = hmac.new(mac_key, b"v1" + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("Encrypted webhook secret failed integrity verification.")

    stream = _keystream(enc_key, nonce, len(ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
    return plaintext.decode("utf-8")


def sign_webhook_payload(secret: str, timestamp: str, body: bytes) -> str:
    """Compute the HMAC-SHA256 signature header for a webhook delivery."""
    signed = timestamp.encode("utf-8") + b"." + body
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _is_public_ip(ip_obj) -> bool:
    """Return True only when *ip_obj* is a globally routable unicast public IP."""
    for net in BLOCKED_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return False

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        mapped = ip_obj.ipv4_mapped
        for net in BLOCKED_NETWORKS:
            if mapped.version == net.version and mapped in net:
                return False

    return not _is_non_public_ip(ip_obj)


def _format_host_header(hostname: str, port: int, scheme: str) -> str:
    """Format the HTTP Host header, bracketing IPv6 literals and non-default ports."""
    host_part = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    default_port = 443 if scheme == "https" else 80
    if port != default_port:
        return f"{host_part}:{port}"
    return host_part


def validate_webhook_url(url: str, *, resolve_dns: bool = True) -> tuple[str, list[str]]:
    """Validate a webhook URL against SSRF and return ``(normalized_url, pinned_ips)``."""
    if not isinstance(url, str):
        raise WebhookValidationError("Webhook URL must be a string.")

    cleaned = url.strip()
    if not cleaned:
        raise WebhookValidationError("Webhook URL is required.")
    if len(cleaned) > MAX_URL_LENGTH:
        raise WebhookValidationError(f"Webhook URL must be at most {MAX_URL_LENGTH} characters.")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise WebhookValidationError("Webhook URL must not contain whitespace or control characters.")

    parsed = urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise WebhookValidationError("Webhook URL must use http:// or https://.")
    if parsed.username is not None or parsed.password is not None:
        raise WebhookValidationError("Webhook URL must not contain embedded credentials.")

    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname:
        raise WebhookValidationError("Webhook URL must include a valid hostname.")
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(BLOCKED_HOSTNAME_SUFFIXES):
        raise WebhookValidationError("Webhook URL must target a public host.")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise WebhookValidationError("Webhook URL contains an invalid port.") from exc

    if explicit_port is not None:
        if explicit_port == 0 or explicit_port not in ALLOWED_PORTS:
            raise WebhookValidationError("Webhook URL port must be 80 or 443.")
        port = explicit_port
    else:
        port = 443 if scheme == "https" else 80

    # Rebuild normalized URL (preserving bracketed IPv6 literal if needed)
    normalized_host = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    netloc = normalized_host if port == default_port else f"{normalized_host}:{port}"
    normalized_url = urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))

    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not _is_public_ip(literal_ip):
            raise WebhookValidationError("Webhook URL must not target a private or reserved IP address.")
        return normalized_url, [str(literal_ip)]

    if not resolve_dns:
        return normalized_url, []

    try:
        addrinfo = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise WebhookValidationError(f"Could not resolve webhook host '{hostname}'.") from exc

    pinned_ips: list[str] = []
    seen: set[str] = set()
    for entry in addrinfo:
        raw_ip = entry[4][0]
        try:
            resolved_ip = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise WebhookValidationError("Webhook host resolved to an invalid IP address.") from exc
        if not _is_public_ip(resolved_ip):
            raise WebhookValidationError("Webhook host resolves to a non-public IP address.")
        ip_str = str(resolved_ip)
        if ip_str not in seen:
            seen.add(ip_str)
            pinned_ips.append(ip_str)

    if not pinned_ips:
        raise WebhookValidationError(f"Webhook host '{hostname}' did not resolve to any IP address.")

    return normalized_url, pinned_ips


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that connects directly to a validated IP without re-resolving DNS."""

    def __init__(self, pinned_ip: str, original_hostname: str, port: int = 80, timeout: float = DEFAULT_TIMEOUT_SECONDS):
        self._pinned_ip = pinned_ip
        self._original_hostname = original_hostname
        super().__init__(host=original_hostname, port=port, timeout=timeout)

    def connect(self):
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a validated IP while verifying TLS against the original hostname."""

    def __init__(
        self,
        pinned_ip: str,
        original_hostname: str,
        port: int = 443,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        context: ssl.SSLContext | None = None,
    ):
        self._pinned_ip = pinned_ip
        self._original_hostname = original_hostname
        self._tls_context = context if context is not None else ssl.create_default_context()
        super().__init__(host=original_hostname, port=port, timeout=timeout, context=self._tls_context)

    def connect(self):
        sock = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        try:
            if self._tunnel_host:
                self.sock = sock
                self._tunnel()
            self.sock = self._tls_context.wrap_socket(
                sock,
                server_hostname=self._original_hostname,
            )
        except Exception:
            sock.close()
            raise


def _send_pinned_request(
    url: str,
    pinned_ip: str,
    body: bytes,
    headers: dict[str, str],
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> tuple[int, str | None, bytes]:
    """Send a single POST request to *url* over a connection pinned to *pinned_ip*."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").rstrip(".").lower()
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"

    request_headers = dict(headers)
    request_headers["Host"] = _format_host_header(hostname, port, scheme)
    request_headers["Content-Length"] = str(len(body))

    if scheme == "https":
        conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
            pinned_ip=pinned_ip,
            original_hostname=hostname,
            port=port,
            timeout=timeout,
        )
    else:
        conn = _PinnedHTTPConnection(
            pinned_ip=pinned_ip,
            original_hostname=hostname,
            port=port,
            timeout=timeout,
        )

    try:
        conn.putrequest("POST", target, skip_host=True, skip_accept_encoding=False)
        for header_name, header_value in request_headers.items():
            conn.putheader(header_name, header_value)
        conn.endheaders(body)
        resp = conn.getresponse()
        location = resp.getheader("Location")
        snippet = resp.read(MAX_RESPONSE_BYTES)
        return resp.status, location, snippet
    finally:
        conn.close()


def _deliver_once_with_redirects(
    url: str,
    body: bytes,
    headers: dict[str, str],
    *,
    timeout: float,
    max_redirects: int,
) -> int:
    """Validate, pin, and POST *body* following safe redirects only."""
    current_url = url
    for redirect_count in range(max_redirects + 1):
        normalized_url, pinned_ips = validate_webhook_url(current_url, resolve_dns=True)
        current_scheme = urlsplit(normalized_url).scheme.lower()
        status, location, _snippet = _send_pinned_request(
            normalized_url,
            pinned_ips[0],
            body,
            headers,
            timeout=timeout,
        )
        if status in (301, 302, 303, 307, 308):
            if not location:
                raise _WebhookNonTransientError(f"Webhook returned redirect {status} without Location header.")
            if redirect_count >= max_redirects:
                raise _WebhookNonTransientError("Webhook exceeded maximum redirect count.")
            next_url = urljoin(normalized_url, location)
            next_scheme = urlsplit(next_url).scheme.lower()
            if current_scheme == "https" and next_scheme == "http":
                raise _WebhookNonTransientError("Refusing HTTPS to HTTP redirect downgrade for webhook delivery.")
            current_url = next_url
            continue
        return status
    raise _WebhookNonTransientError("Webhook exceeded maximum redirect count.")


def deliver_webhook_event(
    url: str,
    secret: str,
    event_type: str,
    payload: dict,
    *,
    max_retries: int = DEFAULT_MAX_RETRIES,
    max_redirects: int = MAX_REDIRECTS,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    sleep_fn=time.sleep,
) -> dict:
    """Deliver a signed JSON webhook event with SSRF validation and bounded retries."""
    delivery_id = str(uuid.uuid4())
    timestamp = utcnow().isoformat()
    envelope = {
        "event": event_type,
        "delivery_id": delivery_id,
        "timestamp": timestamp,
        "data": payload,
    }
    body = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = sign_webhook_payload(secret, timestamp, body)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Smart-Link-Intelligence-Webhook/1.0",
        "X-SLI-Event": event_type,
        "X-SLI-Delivery": delivery_id,
        "X-SLI-Timestamp": timestamp,
        "X-SLI-Signature": signature,
    }

    last_error: str | None = None
    last_status: int | None = None
    attempts = 0

    for attempt in range(max_retries + 1):
        attempts = attempt + 1
        try:
            status = _deliver_once_with_redirects(
                url,
                body,
                headers,
                timeout=timeout,
                max_redirects=max_redirects,
            )
            last_status = status
            if 200 <= status < 300:
                return {
                    "ok": True,
                    "status_code": status,
                    "attempts": attempts,
                    "error": None,
                    "delivery_id": delivery_id,
                }
            last_error = f"Webhook endpoint returned HTTP {status}."
            # Only retry transient HTTP statuses (429 and 5xx)
            if status != 429 and status < 500:
                break
        except (WebhookValidationError, _WebhookNonTransientError, ssl.SSLError) as exc:
            last_error = str(exc)
            break
        except (TimeoutError, OSError, http.client.HTTPException) as exc:
            last_error = str(exc)

        if attempt < max_retries:
            sleep_fn(RETRY_BACKOFF_SECONDS * (attempt + 1))

    return {
        "ok": False,
        "status_code": last_status,
        "attempts": attempts,
        "error": last_error or "Webhook delivery failed.",
        "delivery_id": delivery_id,
    }


def _should_dispatch_dedup(dedup_key: tuple[int, str], now: float | None = None) -> bool:
    """Return True and record *dedup_key* when outside cooldown; bounds cache size."""
    current = time.monotonic() if now is None else now
    cutoff = current - DEDUP_COOLDOWN_SECONDS
    with _DEDUP_LOCK:
        # Evict expired entries first
        expired_keys = [k for k, ts in _DEDUP_CACHE.items() if ts <= cutoff]
        for key in expired_keys:
            _DEDUP_CACHE.pop(key, None)

        last_sent = _DEDUP_CACHE.get(dedup_key)
        if last_sent is not None and last_sent > cutoff:
            return False

        while len(_DEDUP_CACHE) >= MAX_DEDUP_ENTRIES:
            _DEDUP_CACHE.popitem(last=False)

        _DEDUP_CACHE[dedup_key] = current
        _DEDUP_CACHE.move_to_end(dedup_key)
        return True


def _dispatch_worker(user_id: int, event_type: str, payload: dict, db_path: str | None) -> None:
    """Background worker that re-checks tier/config and dispatches one webhook event."""
    try:
        conn = connect_db(db_path)
        try:
            owner = conn.execute(
                "SELECT id, membership_tier, is_premium, premium_expires_at, "
                "ddos_webhook_url, ddos_webhook_secret_enc, ddos_webhook_enabled "
                "FROM users WHERE id = ?",
                [user_id],
            ).fetchone()
        finally:
            conn.close()

        if not owner or get_effective_tier(dict(owner)) != "elite_pro":
            return

        delivery_cfg = get_user_webhook_delivery_config(user_id, database=db_path)
        if not delivery_cfg:
            return

        result = deliver_webhook_event(
            delivery_cfg["url"],
            delivery_cfg["secret"],
            event_type,
            payload,
        )
        if not result["ok"]:
            logger.warning(
                "DDoS webhook delivery failed for user_id=%s event=%s: %s",
                user_id,
                event_type,
                result["error"],
            )
    except Exception:
        logger.warning(
            "Unexpected error delivering DDoS webhook for user_id=%s event=%s",
            user_id,
            event_type,
            exc_info=True,
        )
    finally:
        _PENDING_SLOTS.release()


def enqueue_ddos_webhook(
    user_id: int,
    link_id: int,
    event_type: str,
    payload: dict,
    *,
    db_path: str | None = None,
) -> bool:
    """Enqueue a deduplicated, bounded async webhook delivery. Returns True if queued."""
    dedup_key = (int(link_id), str(event_type))
    if not _should_dispatch_dedup(dedup_key):
        return False

    if not _PENDING_SLOTS.acquire(blocking=False):
        logger.warning(
            "Dropping DDoS webhook for user_id=%s link_id=%s event=%s: queue full",
            user_id,
            link_id,
            event_type,
        )
        return False

    try:
        _EXECUTOR.submit(_dispatch_worker, int(user_id), str(event_type), dict(payload), db_path)
        return True
    except Exception:
        _PENDING_SLOTS.release()
        logger.warning(
            "Failed to submit DDoS webhook task for user_id=%s link_id=%s event=%s",
            user_id,
            link_id,
            event_type,
            exc_info=True,
        )
        return False

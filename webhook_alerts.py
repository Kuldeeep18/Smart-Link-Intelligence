"""
SSRF-validated, HMAC-signed webhook alerts for Elite Pro DDoS events.
"""

import base64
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
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import config

logger = logging.getLogger(__name__)

# Bounded background worker pool & queue so slow/malicious endpoints cannot exhaust threads/memory
_MAX_WORKERS = 4
_MAX_PENDING_TASKS = 64
_EXECUTOR = ThreadPoolExecutor(max_workers=_MAX_WORKERS, thread_name_prefix="ddos-webhook")
_PENDING_SEM = threading.BoundedSemaphore(_MAX_PENDING_TASKS)

# Deduplication cache: {(link_id, event_type, protection_level): timestamp}
_DEDUP_LOCK = threading.Lock()
_DEDUP_CACHE = {}
_DEDUP_WINDOW_SECONDS = 30.0
_DEDUP_MAX_SIZE = 1000

WEBHOOK_CONNECT_TIMEOUT = 5.0
WEBHOOK_READ_TIMEOUT = 5.0
WEBHOOK_MAX_RETRIES = 2
WEBHOOK_MAX_REDIRECTS = 3
WEBHOOK_MAX_RESPONSE_BYTES = 65536  # 64 KiB
ALLOWED_WEBHOOK_PORTS = frozenset({80, 443})

_NAT64_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NETWORK = ipaddress.ip_network("64:ff9b:1::/48")

BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.aws.internal",
})


def _get_encryption_subkeys() -> tuple:
    """Derive separate encryption and MAC subkeys from a real environment secret.

    Fails closed if neither WEBHOOK_ENCRYPTION_KEY nor a non-default FLASK_SECRET is set.
    """
    raw = os.environ.get("WEBHOOK_ENCRYPTION_KEY") or os.environ.get("FLASK_SECRET")
    if not raw or config.is_default_secret(raw):
        raise RuntimeError(
            "Webhook secret encryption requires WEBHOOK_ENCRYPTION_KEY or a non-default FLASK_SECRET."
        )
    master = hashlib.sha256(raw.encode("utf-8")).digest()
    enc_key = hmac.new(master, b"webhook-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"webhook-mac-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def encrypt_webhook_secret(plaintext: str) -> str:
    """Encrypt a webhook signing secret for storage at rest."""
    if not plaintext:
        return ""
    enc_key, mac_key = _get_encryption_subkeys()
    nonce = secrets.token_bytes(16)
    data = plaintext.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(data))
    ciphertext = bytes(a ^ b for a, b in zip(data, stream))
    mac = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(nonce + ciphertext + mac).decode("ascii")
    return f"v1:{token}"


def decrypt_webhook_secret(stored: str) -> str:
    """Decrypt a stored webhook signing secret. Rejects unprefixed plaintext."""
    if not stored or not isinstance(stored, str):
        return ""
    if not stored.startswith("v1:"):
        logger.error("Rejected unencrypted or unrecognized webhook secret format")
        return ""
    try:
        enc_key, mac_key = _get_encryption_subkeys()
        raw = base64.urlsafe_b64decode(stored[3:].encode("ascii"))
        if len(raw) < 48:  # 16 nonce + 32 hmac
            return ""
        nonce = raw[:16]
        ciphertext = raw[16:-32]
        mac = raw[-32:]
        expected_mac = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected_mac):
            logger.error("Webhook secret integrity check failed")
            return ""
        stream = _keystream(enc_key, nonce, len(ciphertext))
        return bytes(a ^ b for a, b in zip(ciphertext, stream)).decode("utf-8")
    except Exception:
        logger.error("Failed to decrypt webhook secret")
        return ""


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.sixtofour is not None or ip.teredo is not None:
            return False
        elif ip in _NAT64_NETWORK or ip in _NAT64_LOCAL_NETWORK:
            return False

    return bool(ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ))


def _default_resolver(hostname: str, port: int) -> list:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return ips


def validate_webhook_url(url: str, resolver=None):
    """Validate a webhook URL against SSRF rules and resolve/pin its destination IPs.

    Returns (is_valid: bool, error_message: str | None, pinned: dict | None).
    """
    if not url or not isinstance(url, str):
        return False, "Webhook URL is required.", None

    url = url.strip()
    if len(url) > 2048:
        return False, "Webhook URL is too long.", None

    try:
        parsed = urlsplit(url)
    except ValueError:
        return False, "Malformed webhook URL.", None

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, "Webhook URL must use http or https.", None

    if parsed.username is not None or parsed.password is not None:
        return False, "Webhook URL must not contain embedded credentials.", None

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return False, "Webhook URL must include a valid hostname.", None

    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".localhost") or hostname.endswith(".local") or hostname.endswith(".internal"):
        return False, "Webhook URL host is not allowed.", None

    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        return False, "Webhook URL has an invalid port.", None

    if port not in ALLOWED_WEBHOOK_PORTS:
        return False, "Webhook URL port is not allowed (only 80 and 443 are permitted).", None

    # If hostname is an IP literal, validate it directly.
    try:
        ipaddress.ip_address(hostname)
        ips = [hostname]
    except ValueError:
        resolve_fn = resolver or _default_resolver
        try:
            ips = resolve_fn(hostname, port)
        except OSError:
            return False, "Could not resolve webhook hostname.", None

    if not ips:
        return False, "Webhook hostname did not resolve to any IP address.", None

    for ip_str in ips:
        if not _is_public_ip(ip_str):
            return False, f"Webhook destination IP is not allowed ({ip_str}).", None

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    pinned = {
        "url": url,
        "scheme": scheme,
        "hostname": hostname,
        "port": port,
        "path": path,
        "ips": ips,
    }
    return True, None, pinned


def build_webhook_payload(event: str, data: dict, timestamp: str = None) -> tuple:
    """Build deterministic JSON payload and return (raw_body: str, timestamp: str)."""
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    payload = {
        "event": event,
        "timestamp": ts,
        "data": data,
    }
    raw_body = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return raw_body, ts


def sign_webhook_payload(secret: str, timestamp: str, raw_body: str) -> str:
    """Generate HMAC-SHA256 signature header value: sha256=<hex_digest>."""
    signed = f"{timestamp}.{raw_body}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _format_host_header(hostname: str, scheme: str, port: int) -> str:
    display_host = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return display_host
    return f"{display_host}:{port}"


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a pinned IP while verifying TLS against hostname."""

    def __init__(self, pinned_ip: str, hostname: str, port: int, timeout: float):
        context = ssl.create_default_context()
        super().__init__(host=hostname, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._target_hostname = hostname

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._target_hostname)


def _send_pinned_request(pinned: dict, headers: dict, body_bytes: bytes):
    """Send a single POST request to the validated pinned IP with bounded response reading."""
    target_ip = pinned["ips"][0]
    hostname = pinned["hostname"]
    port = pinned["port"]
    scheme = pinned["scheme"]
    path = pinned["path"]

    if scheme == "https":
        conn = _PinnedHTTPSConnection(target_ip, hostname, port, timeout=WEBHOOK_READ_TIMEOUT)
    else:
        conn = http.client.HTTPConnection(target_ip, port, timeout=WEBHOOK_CONNECT_TIMEOUT)

    try:
        req_headers = dict(headers)
        req_headers["Host"] = _format_host_header(hostname, scheme, port)
        conn.request("POST", path, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        location = resp.getheader("Location")
        status = resp.status
        resp.read(WEBHOOK_MAX_RESPONSE_BYTES)
        return status, location
    finally:
        conn.close()


def deliver_webhook(url: str, secret: str, event: str, data: dict, resolver=None, sender=None) -> bool:
    """Validate URL, sign payload, and deliver with bounded retries and redirect validation."""
    raw_body, timestamp = build_webhook_payload(event, data)
    signature = sign_webhook_payload(secret, timestamp, raw_body)
    headers = {
        "Content-Type": "application/json",
        "X-Webhook-Signature": signature,
        "X-Webhook-Timestamp": timestamp,
        "X-Webhook-Event": event,
    }
    body_bytes = raw_body.encode("utf-8")
    send_fn = sender or _send_pinned_request

    for _attempt in range(WEBHOOK_MAX_RETRIES + 1):
        try:
            redirects = 0
            target_url = url
            prev_scheme = (urlsplit(target_url).scheme or "").lower()
            while True:
                ok, err, pinned = validate_webhook_url(target_url, resolver=resolver)
                if not ok:
                    logger.warning("Webhook delivery blocked by SSRF check: %s", err)
                    return False

                if prev_scheme == "https" and pinned["scheme"] == "http":
                    logger.warning("Webhook redirect blocked: HTTPS to HTTP downgrade")
                    return False

                status, location = send_fn(pinned, headers, body_bytes)
                if status in (301, 302, 303, 307, 308):
                    if not location or redirects >= WEBHOOK_MAX_REDIRECTS:
                        logger.warning("Webhook redirect blocked or limit exceeded")
                        return False
                    prev_scheme = pinned["scheme"]
                    target_url = urljoin(target_url, location)
                    redirects += 1
                    continue

                if 200 <= status < 300:
                    return True
                if status >= 500:
                    break  # Retry on server errors
                logger.warning("Webhook endpoint returned non-success status: %s", status)
                return False
        except ssl.SSLError:
            logger.warning("Webhook delivery aborted due to TLS/SSL error")
            return False
        except Exception as exc:
            logger.warning("Webhook delivery attempt failed: %s", type(exc).__name__)

        if _attempt < WEBHOOK_MAX_RETRIES:
            time.sleep(0.2 * (2 ** _attempt))

    return False


def _should_dedup(link_id, event_type: str, protection_level: int) -> bool:
    now = time.monotonic()
    key = (link_id, event_type, protection_level)
    with _DEDUP_LOCK:
        # Prune stale entries
        expired = [k for k, ts in _DEDUP_CACHE.items() if now - ts > _DEDUP_WINDOW_SECONDS]
        for k in expired:
            _DEDUP_CACHE.pop(k, None)
        if key in _DEDUP_CACHE:
            return True
        # Cap cache size by evicting oldest entries
        if len(_DEDUP_CACHE) >= _DEDUP_MAX_SIZE:
            oldest_key = min(_DEDUP_CACHE, key=_DEDUP_CACHE.get)
            _DEDUP_CACHE.pop(oldest_key, None)
        _DEDUP_CACHE[key] = now
        return False


def _run_delivery_with_release(url, secret, event_type, data):
    try:
        deliver_webhook(url, secret, event_type, data)
    finally:
        _PENDING_SEM.release()


def enqueue_ddos_webhook(url: str, secret: str, event_type: str, link_id, short_code: str, reason: str, protection_level: int, action: str) -> bool:
    """Enqueue a DDoS webhook alert on the bounded background executor."""
    if not url or not secret:
        return False
    if _should_dedup(link_id, event_type, protection_level):
        return False
    if not _PENDING_SEM.acquire(blocking=False):
        logger.warning("Webhook queue full; dropping alert for link %s", link_id)
        return False

    data = {
        "link_id": str(link_id),
        "short_code": short_code or "",
        "reason": reason,
        "protection_level": str(protection_level),
        "action": action,
    }
    try:
        _EXECUTOR.submit(_run_delivery_with_release, url, secret, event_type, data)
        return True
    except Exception:
        _PENDING_SEM.release()
        logger.warning("Failed to enqueue webhook delivery task")
        return False

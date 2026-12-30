"""
Smart Link Intelligence - Configuration
All configuration constants and settings
"""

import logging
import os
from dotenv import load_dotenv
from datetime import timedelta

# Load environment variables from .env file
load_dotenv(os.path.join(os.path.dirname(__file__), '.env'))


def _env_flag(name: str, default: bool = False) -> bool:
    """Parse boolean environment flag strings safely."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_positive_int(name: str, default: int = 1) -> int:
    """Parse a positive integer environment setting, falling back on bad input.

    A malformed value (non-numeric, empty, zero, or negative) must not crash
    the app at import time; it falls back to *default* instead.
    """
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw.strip())
    except (AttributeError, TypeError, ValueError):
        return default
    return value if value >= 1 else default


# Proxy Configuration
# Proxy headers (X-Forwarded-For / X-Real-IP) are untrusted unless explicitly enabled.
TRUST_PROXY_HEADERS = _env_flag("TRUST_PROXY_HEADERS", False)
PROXY_HOP_COUNT = _env_positive_int("PROXY_HOP_COUNT", 1)

# Rate-Limit Storage Configuration
# Supported backends: "sqlite" (shared across workers via WAL), "memory", "redis".
RATE_LIMIT_BACKEND = (os.environ.get("RATE_LIMIT_BACKEND") or "sqlite").strip().lower()
RATE_LIMIT_STORAGE_URL = (
    os.environ.get("RATE_LIMIT_STORAGE_URL") or os.environ.get("REDIS_URL") or ""
).strip()

# Database Configuration
# Override with the SMARTLINK_DB environment variable (e.g. in .env); defaults to
# smart_links.db next to this file so the app works from any working directory.
DATABASE = os.environ.get(
    "SMARTLINK_DB", os.path.join(os.path.dirname(__file__), "smart_links.db")
)

# Session Configuration
SESSION_COOKIE_NAME = "smartlink_session"
USER_SESSION_KEY = "uid"
ADMIN_SESSION_KEY = "admin_uid"

# Link Behavior Configuration
RETURNING_WINDOW_HOURS = 48
MULTI_CLICK_THRESHOLD = 3
SUSPICIOUS_INTERVAL_SECONDS = 1.0
ATTENTION_DECAY_DAYS = 14
STATE_DECAY_DAYS = 21

# File Upload Configuration
UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "static", "uploads")
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
MAX_IMAGE_SIZE = (800, 600)  # Max width, height in pixels

# Membership Configuration
MEMBERSHIP_TIERS = {
    "free": {
        "max_links": 10, 
        "validity_days": 7, 
        "name": "Free User", 
        "custom_ads": False, 
        "ddos_protection": False, 
        "ad_free": False
    },
    "elite": {
        "max_links": 35, 
        "validity_days": None, 
        "name": "Elite User", 
        "custom_ads": False, 
        "ddos_protection": False, 
        "ad_free": False
    },
    "elite_pro": {
        "max_links": float('inf'), 
        "validity_days": None, 
        "name": "Elite Pro User", 
        "custom_ads": True, 
        "ddos_protection": True, 
        "ad_free": True
    },
}

# Flask Configuration
#
# The fallback secret below exists only so a fresh checkout runs locally with
# zero setup. It is public (it is right here in the repo), so anyone can forge
# a session cookie signed with it. Production deployments must set a real,
# random FLASK_SECRET in the environment / .env file.
DEFAULT_FLASK_SECRET = "dev-secret-change-me"

# Set REQUIRE_FLASK_SECRET=1 (alias: FLASK_SECRET_STRICT=1) in production to
# refuse to start while the public default secret is still in use, instead of
# only logging a warning.
STRICT_FLASK_SECRET = _env_flag("REQUIRE_FLASK_SECRET") or _env_flag(
    "FLASK_SECRET_STRICT"
)

# Only enable Secure cookies when the app is actually served over HTTPS;
# turning it on for plain-http local development would silently stop the
# browser from sending the session cookie back, breaking login.
SESSION_COOKIE_SECURE = _env_flag("SESSION_COOKIE_SECURE", False)

logger = logging.getLogger(__name__)


def is_default_secret(secret) -> bool:
    """Return True when *secret* is missing or the public dev fallback."""
    return not secret or secret == DEFAULT_FLASK_SECRET


def validate_secret_key(secret, *, debug=False, testing=False, strict=None):
    """Warn about (or, in strict mode, reject) the default Flask secret.

    Returns True when a real secret is configured. When the default secret
    is active this logs a clear startup warning in non-debug/non-testing
    runs, and raises RuntimeError when strict enforcement is on so a
    misconfigured production deploy fails fast instead of serving forgeable
    sessions. Debug/testing runs stay quiet so local work is not noisy.
    """
    if not is_default_secret(secret):
        return True
    if strict is None:
        strict = STRICT_FLASK_SECRET
    message = (
        "FLASK_SECRET is not set, so the public default secret "
        f"({DEFAULT_FLASK_SECRET!r}) is being used to sign session cookies. "
        "Anyone can forge sessions with it. Set a long random FLASK_SECRET "
        "in the environment before deploying."
    )
    if strict:
        raise RuntimeError(message + " Refusing to start (strict mode).")
    if not debug and not testing:
        logger.warning(message)
    return False


FLASK_CONFIG = {
    "SECRET_KEY": os.environ.get("FLASK_SECRET", DEFAULT_FLASK_SECRET),
    "SESSION_COOKIE_NAME": SESSION_COOKIE_NAME,
    # Keep the session cookie away from JavaScript (XSS cannot read it),
    # stop it riding along on cross-site POSTs, and only send it over
    # HTTPS when SESSION_COOKIE_SECURE=1 says the deployment has TLS.
    "SESSION_COOKIE_HTTPONLY": True,
    "SESSION_COOKIE_SAMESITE": "Lax",
    "SESSION_COOKIE_SECURE": SESSION_COOKIE_SECURE,
    "PERMANENT_SESSION_LIFETIME": timedelta(days=30),
    "UPLOAD_FOLDER": UPLOAD_FOLDER,
    "MAX_CONTENT_LENGTH": 16 * 1024 * 1024,  # 16MB max file size
}

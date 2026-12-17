"""
Smart Link Intelligence - Configuration
All configuration constants and settings
"""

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


# Proxy Configuration
# Proxy headers (X-Forwarded-For / X-Real-IP) are untrusted unless explicitly enabled.
TRUST_PROXY_HEADERS = _env_flag("TRUST_PROXY_HEADERS", False)
PROXY_HOP_COUNT = max(1, int(os.environ.get("PROXY_HOP_COUNT", "1") or "1"))

# Database Configuration
# Override with the SMARTLINK_DB environment variable (e.g. in .env); defaults to
# smart_links.db next to this file so the app works from any working directory.
DATABASE = os.environ.get(
    "SMARTLINK_DB", os.path.join(os.path.dirname(__file__), "smart_links.db")
)

# Session Configuration
SESSION_COOKIE_NAME = "smartlink_session"
USER_SESSION_KEY = "uid"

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
FLASK_CONFIG = {
    "SECRET_KEY": os.environ.get("FLASK_SECRET", "dev-secret-change-me"),
    "SESSION_COOKIE_NAME": SESSION_COOKIE_NAME,
    "SESSION_COOKIE_HTTPONLY": True,
    "SESSION_COOKIE_SAMESITE": "Lax",
    "UPLOAD_FOLDER": UPLOAD_FOLDER,
    "MAX_CONTENT_LENGTH": 16 * 1024 * 1024,  # 16MB max file size
}

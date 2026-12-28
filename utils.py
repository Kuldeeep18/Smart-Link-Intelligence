"""
Smart Link Intelligence - Utility Functions
Geolocation, device detection, email, and other utility functions
"""

import hashlib
import ipaddress
import logging
import os
import re
import string
import threading
import time
import uuid
import smtplib
import requests
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from collections import Counter, OrderedDict
from email.message import EmailMessage
from urllib.parse import urlparse
from flask import request, session
import config
from database import query_db, execute_db
from config import SUSPICIOUS_INTERVAL_SECONDS, MULTI_CLICK_THRESHOLD, RETURNING_WINDOW_HOURS

logger = logging.getLogger(__name__)


def _env_int(name, default, minimum=None, maximum=None):
    """Read a positive integer environment setting, falling back on bad input."""
    raw_value = os.getenv(name)
    if raw_value is None:
        return default
    try:
        value = int(str(raw_value).strip())
    except (TypeError, ValueError):
        return default
    if minimum is not None and value < minimum:
        return default
    if maximum is not None and value > maximum:
        return default
    return value


def escape_like(value: str) -> str:
    """Escape SQLite LIKE wildcards (`%`, `_`) and the `!` escape character."""
    return value.replace("!", "!!").replace("%", "!%").replace("_", "!_")


def escape_like_pattern(value: str) -> str:
    """Wrap a user search string in wildcards with LIKE metacharacters escaped for `ESCAPE '!'`."""
    return f"%{escape_like(value)}%"

def sanitize_csv_cell(value):
    """Prefix formula-like strings with a quote so spreadsheets read them as text."""
    if not isinstance(value, str) or not value.strip():
        return value
    if value[0] in ("\t", "\r") or value.lstrip()[0] in ("=", "+", "-", "@"):
        return "'" + value
    return value


HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}\Z")


def is_valid_http_url(url) -> bool:
    """Return True if url is a well-formed http:// or https:// URL with a network location."""
    if not isinstance(url, str) or not url or url.strip() != url:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return False
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)


def is_valid_hex_color(color) -> bool:
    """Return True if color is a strict 6-digit hex color code (#RRGGBB)."""
    return isinstance(color, str) and bool(HEX_COLOR_RE.fullmatch(color))


def validate_password_strength(password: str) -> list[str]:
    """Return the password-strength errors for ``password`` (empty if valid).

    Shared by signup and the Settings password change so both enforce
    exactly the same rules with exactly the same messages.
    """
    if not password:
        return ["Password is required"]
    errors = []
    if len(password) < 8:
        errors.append("Password must be at least 8 characters long")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must contain at least one uppercase letter")
    if not re.search(r"[a-z]", password):
        errors.append("Password must contain at least one lowercase letter")
    if not re.search(r"\d", password):
        errors.append("Password must contain at least one number")
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        errors.append("Password must contain at least one special character")
    return errors


def utcnow() -> datetime:
    """Get current naive UTC datetime."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def hash_value(value: str) -> str:
    """Hash a value using SHA256"""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_code(length: int = 6) -> str:
    """Generate a random code"""
    alphabet = string.ascii_letters + string.digits
    return "".join(alphabet[int.from_bytes(os.urandom(2), "big") % len(alphabet)] for _ in range(length))


def ensure_session() -> str:
    """Ensure session ID exists and return it"""
    sess_id = session.get("sid")
    if sess_id:
        return sess_id
    sess_id = str(uuid.uuid4())
    session["sid"] = sess_id
    return sess_id


def get_link_password_hash(link):
    """Safely get password hash from link row object"""
    try:
        return link["password_hash"] if link["password_hash"] else None
    except (KeyError, IndexError, TypeError):
        return None


def send_email(to_email, subject, html_content, mock_full_content=False):
    """Send an HTML email over SMTP.

    Returns True when the message is sent or when mock mode intentionally skips
    delivery because EMAIL_USER/EMAIL_PASS are missing, and False on SMTP failure.
    ``mock_full_content`` is kept for backwards compatibility; message bodies are
    never written to logs.
    """
    email_user = os.getenv("EMAIL_USER")
    email_pass = os.getenv("EMAIL_PASS")

    if not email_user or not email_pass:
        logger.info("Email delivery is in mock mode because SMTP credentials are not configured.")
        logger.debug("Mock email not sent (to=%s, subject=%s); body omitted from logs.", to_email, subject)
        return True

    smtp_host = (os.getenv("SMTP_HOST") or "smtp.gmail.com").strip() or "smtp.gmail.com"
    smtp_port = _env_int("SMTP_PORT", 587, minimum=1, maximum=65535)
    smtp_timeout = _env_int("SMTP_TIMEOUT", 10, minimum=1)

    msg = EmailMessage()
    msg["From"] = email_user
    msg["To"] = to_email
    msg["Subject"] = subject

    msg.set_content("This email requires HTML support.")
    msg.add_alternative(html_content, subtype="html")

    try:
        # TLS is preferred (secure + widely allowed)
        with smtplib.SMTP(smtp_host, smtp_port, timeout=smtp_timeout) as server:
            server.starttls()
            server.login(email_user, email_pass)
            server.send_message(msg)
        logger.info("Email sent to %s", to_email)
        return True
    except smtplib.SMTPAuthenticationError:
        logger.error("Email delivery failed: SMTP authentication failed. Check the configured App Password.")
        return False
    except Exception as exc:
        logger.error("Email delivery failed (%s): %s", type(exc).__name__, exc)
        return False


def classify_behavior(link_id: int, session_id: str, visits, now: datetime, behavior_rule=None) -> str:
    """Classify user behavior based on custom or default rules"""
    
    # Get behavior rule settings safely
    if behavior_rule:
        # Convert to dict if it's a sqlite3.Row object
        behavior_rule = dict(behavior_rule)
        # Use .get() to avoid KeyError if the dict is missing these specific keys
        returning_window_hours = behavior_rule.get("returning_window_hours", RETURNING_WINDOW_HOURS)
        interested_threshold = behavior_rule.get("interested_threshold", 2)
        engaged_threshold = behavior_rule.get("engaged_threshold", MULTI_CLICK_THRESHOLD)
    else:
        # Use default values if no rule provided
        returning_window_hours = RETURNING_WINDOW_HOURS
        interested_threshold = 2
        engaged_threshold = MULTI_CLICK_THRESHOLD
    
    # Count recent visits within the custom window
    recent = [datetime.fromisoformat(v["ts"]) for v in visits if (now - datetime.fromisoformat(v["ts"])) < timedelta(hours=returning_window_hours)]
    
    # Count total visits for this session
    res = query_db(
        """
        SELECT COUNT(*) AS c FROM visits
        WHERE link_id = ? AND session_id = ?
        """,
        [link_id, session_id],
        one=True,
    )
    per_session = res["c"] if res else 0

    # Apply custom thresholds
    if per_session >= engaged_threshold:
        return "Highly engaged", per_session
    if len(recent) >= interested_threshold:
        return "Interested", per_session
    return "Curious", per_session


def detect_suspicious(visits, now: datetime, ip_hash: str = None, rules: dict = None) -> bool:
    """
    Detect suspicious activity based on bot-like patterns.
    
    This function now looks for:
    1. Extremely rapid requests from the SAME IP (< Customizable)
    2. Repeated identical patterns (bot signatures)
    
    It does NOT flag legitimate high traffic as suspicious.
    Load testing and legitimate high-frequency traffic is allowed.
    """
    if not rules:
        rules = {'rapid_click_limit': 0.1}

    if len(visits) < 3:
        return False
    
    # If we have the current IP hash, check for rapid requests from THIS specific IP
    if ip_hash:
        # Get recent visits from this specific IP
        same_ip_visits = [v for v in visits if v['ip_hash'] == ip_hash]
        
        if len(same_ip_visits) >= 2:
            # Check if this IP is making requests faster than humanly possible
            latest = datetime.fromisoformat(same_ip_visits[0]["ts"])
            second_latest = datetime.fromisoformat(same_ip_visits[1]["ts"])
            delta = (latest - second_latest).total_seconds()
            
            # Flag as suspicious if same IP makes requests < rapid_click_limit
            rapid_limit = rules.get('rapid_click_limit', 0.3)
            if delta < rapid_limit:
                return True
    
    # Check for burst pattern: 8+ requests in 1 second (clear bot signature)
    # Increased threshold from 5 to 8 and reduced time from 2s to 1s
    # This catches obvious bots but allows legitimate rapid clicking
    recent_timestamps = [datetime.fromisoformat(v["ts"]) for v in visits[:15]]
    if len(recent_timestamps) >= 8:
        time_span = (recent_timestamps[0] - recent_timestamps[7]).total_seconds()
        if time_span < 1.0:
            return True
    
    return False


def decide_target(link, behavior: str, session_count: int) -> str:
    """Decide target URL based on behavior and rules"""
    # Use dictionary syntax for sqlite3.Row
    rule = (link["behavior_rule"] if link["behavior_rule"] else "standard").lower()
    
    if rule == "progression":
        if session_count <= 1:
            return link["primary_url"]
        if session_count == 2:
            return link["returning_url"]
        return link["cta_url"]

    # standard behavior-based routing
    if behavior == "Highly engaged":
        return link["cta_url"]
    if behavior == "Interested":
        return link["returning_url"]
    return link["primary_url"]


def evaluate_state(link_id: int, now: datetime, rules: dict = None) -> str:
    """Evaluate link state based on activity"""
    if not rules:
        rules = {'health_kill_switch': 20}
        
    from config import STATE_DECAY_DAYS, ATTENTION_DECAY_DAYS
    
    recent = query_db(
        """
        SELECT ts, is_suspicious FROM visits
        WHERE link_id = ?
        ORDER BY ts DESC
        LIMIT 30
        """,
        [link_id],
    )
    if not recent:
        return "Active"

    latest_time = datetime.fromisoformat(recent[0]["ts"])
    days_since = (now - latest_time).days
    suspicious_hits = sum(1 for v in recent if v["is_suspicious"])

    kill_threshold = rules.get('health_kill_switch', 20)
    
    if suspicious_hits >= kill_threshold:
        return "Inactive"
    if days_since > STATE_DECAY_DAYS:
        return "Inactive"
    if days_since > ATTENTION_DECAY_DAYS:
        return "Decaying"
    if len(recent) >= 10:
        return "High Interest"
    return "Active"


def trust_score(link_id: int, cutoff=None) -> int:
    """Calculate trust score for a link, optionally within retention."""
    clause = ""
    params = [link_id]
    if cutoff is not None:
        clause = " AND substr(replace(ts, 'T', ' '), 1, 19) >= ?"
        params.append(cutoff)
    metrics = query_db(
        """
        SELECT
            COUNT(*) AS total,
            SUM(is_suspicious) AS suspicious,
            SUM(CASE WHEN behavior = 'Highly engaged' THEN 1 ELSE 0 END) AS engaged
        FROM visits WHERE link_id = ?
        """ + clause,
        params,
        one=True,
    )
    total = metrics["total"] or 0
    suspicious = metrics["suspicious"] or 0
    engaged = metrics["engaged"] or 0
    if total == 0:
        return 50
    score = 70 + int((engaged / max(total, 1)) * 20) - int((suspicious / max(total, 1)) * 40)
    return max(1, min(score, 100))


def attention_decay(visits):
    """Calculate attention decay over time"""
    if not visits:
        return []
    # bucket by day to show drop-off
    buckets = {}
    for v in visits:
        day = datetime.fromisoformat(v["ts"]).date().isoformat()
        buckets[day] = buckets.get(day, 0) + 1
    return [{"day": k, "count": buckets[k]} for k in sorted(buckets.keys())]


def detect_device(user_agent: str) -> str:
    """Detect device type from user agent string"""
    ua = user_agent.lower()
    # iPad UAs also carry "Mobile", so check the iPad token before the phone rules
    if "ipad" in ua:
        return "Tablet"
    if "mobile" in ua or "android" in ua or "iphone" in ua:
        return "Mobile"
    elif "tablet" in ua or "ipad" in ua:
        return "Tablet"
    else:
        return "Desktop"


class BoundedTTLCache:
    """Thread-safe, bounded LRU + TTL in-memory cache backed by OrderedDict."""

    def __init__(self, max_keys: int = 2048, ttl_seconds: float = 3600.0, clock=None):
        self._max_keys = max(1, int(max_keys))
        self._ttl_seconds = max(0.0, float(ttl_seconds))
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[float, object]] = OrderedDict()

    def _evict_expired_head_locked(self, now: float, max_probe: int = 64) -> None:
        expired = []
        for idx, (key, (expires_at, _)) in enumerate(self._entries.items()):
            if idx >= max_probe:
                break
            if now >= expires_at:
                expired.append(key)
        for key in expired:
            self._entries.pop(key, None)

    def get(self, key: str, default=None):
        now = self._clock()
        with self._lock:
            item = self._entries.get(key)
            if item is None:
                return default
            expires_at, value = item
            if now >= expires_at:
                self._entries.pop(key, None)
                return default
            self._entries.move_to_end(key)
            return value.copy() if isinstance(value, dict) else value

    def set(self, key: str, value) -> None:
        now = self._clock()
        expires_at = now + self._ttl_seconds
        stored = value.copy() if isinstance(value, dict) else value
        with self._lock:
            if key in self._entries:
                self._entries[key] = (expires_at, stored)
                self._entries.move_to_end(key)
            else:
                self._entries[key] = (expires_at, stored)
            if len(self._entries) > self._max_keys:
                self._evict_expired_head_locked(now)
            while len(self._entries) > self._max_keys:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __contains__(self, key: str) -> bool:
        return self.get(key) is not None

    def __getitem__(self, key: str):
        value = self.get(key)
        if value is None:
            raise KeyError(key)
        return value

    def __setitem__(self, key: str, value) -> None:
        self.set(key, value)

    def __len__(self) -> int:
        now = self._clock()
        with self._lock:
            expired = [k for k, (exp, _) in self._entries.items() if now >= exp]
            for k in expired:
                self._entries.pop(k, None)
            return len(self._entries)


# Bounded, thread-safe TTL caches for geolocation and ISP lookups
geo_cache = BoundedTTLCache(
    max_keys=_env_int("GEO_CACHE_MAX_KEYS", 2048, minimum=1),
    ttl_seconds=_env_int("GEO_CACHE_TTL_SECONDS", 3600, minimum=1),
)
isp_cache = BoundedTTLCache(
    max_keys=_env_int("ISP_CACHE_MAX_KEYS", 2048, minimum=1),
    ttl_seconds=_env_int("ISP_CACHE_TTL_SECONDS", 3600, minimum=1),
)
_public_ip_cache = BoundedTTLCache(
    max_keys=4,
    ttl_seconds=_env_int("PUBLIC_IP_CACHE_TTL_SECONDS", 300, minimum=1),
)


def _parse_ip_address(ip: str):
    """Parse and validate an IPv4/IPv6 address, returning None for non-IP strings."""
    if not isinstance(ip, str):
        return None
    candidate = ip.strip()
    if not candidate:
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _resolve_public_ip():
    """Return a validated global public IP via cache or get_public_ip_fallback()."""
    cached = _public_ip_cache.get("self")
    if cached:
        return cached
    public_ip = get_public_ip_fallback()
    ip_obj = _parse_ip_address(public_ip)
    if ip_obj is not None and ip_obj.is_global:
        normalized = str(ip_obj)
        _public_ip_cache.set("self", normalized)
        return normalized
    return None


def _proxy_hop_count() -> int:
    """Return the configured proxy hop count, defaulting to 1 on bad values."""
    try:
        hop_count = int(getattr(config, "PROXY_HOP_COUNT", 1))
    except (TypeError, ValueError):
        return 1
    return hop_count if hop_count >= 1 else 1


def get_client_ip():
    """Return the client IP, honoring proxy headers only when TRUST_PROXY_HEADERS is enabled.

    Even when proxy headers are trusted, the selected value must parse as a
    real IP address. A malformed X-Forwarded-For hop or X-Real-IP, or a
    forwarded chain shorter than PROXY_HOP_COUNT (which would otherwise
    expose the leftmost, most spoofable entry), falls back to
    ``request.remote_addr``.
    """
    if getattr(config, "TRUST_PROXY_HEADERS", False):
        hops = [
            ip.strip()
            for header in request.headers.getlist("X-Forwarded-For")
            for ip in header.split(",")
            if ip.strip()
        ]
        if hops:
            hop_count = _proxy_hop_count()
            if len(hops) >= hop_count:
                selected = _parse_ip_address(hops[len(hops) - hop_count])
                if selected is not None:
                    return str(selected)
            return request.remote_addr or "unknown"

        real_ip = _parse_ip_address(request.headers.get("X-Real-IP") or "")
        if real_ip is not None:
            return str(real_ip)

    return request.remote_addr or "unknown"


def get_public_ip_fallback():
    """Fetch the server's own public IP"""
    try:
        response = requests.get('https://api.ipify.org', timeout=3)
        if response.status_code == 200:
            return response.text.strip()
    except Exception as e:
        print(f"Could not fetch public IP: {e}")
    return None


def get_api_location(ip: str) -> dict:
    """Get location data from IP2Location / ip-api.com with bounded TTL caching."""
    ip_obj = _parse_ip_address(ip)
    if ip_obj is None:
        return {'status': 'fail'}

    canonical_ip = str(ip_obj)

    # Check cache before resolving non-global fallback so repeated calls per click are deduplicated
    cached = geo_cache.get(canonical_ip)
    if cached is not None:
        return cached

    lookup_ip = canonical_ip
    if not ip_obj.is_global:
        print(f"Private IP detected ({canonical_ip}). Attempting to fetch public IP for geolocation...", flush=True)
        public_ip = _resolve_public_ip()
        if public_ip:
            print(f"Using public IP {public_ip} instead of {canonical_ip}", flush=True)
            lookup_ip = public_ip
            cached_public = geo_cache.get(lookup_ip)
            if cached_public is not None:
                geo_cache.set(canonical_ip, cached_public)
                return cached_public
        else:
            return {'status': 'private'}

    # Priority 1: IP2Location.io (only when API key is explicitly configured)
    api_key = (os.environ.get("IP2LOCATION_API_KEY") or "").strip()
    if api_key:
        try:
            url = f"https://api.ip2location.io/?key={api_key}&ip={lookup_ip}&format=json"
            response = requests.get(url, timeout=3)

            if response.status_code == 200:
                data = response.json()
                if 'country_name' in data:
                    mapped_data = {
                        'status': 'success',
                        'country': data.get('country_name'),
                        'countryCode': data.get('country_code'),
                        'regionName': data.get('region_name'),
                        'city': data.get('city_name'),
                        'lat': data.get('latitude'),
                        'lon': data.get('longitude'),
                        'timezone': data.get('time_zone'),
                        'isp': data.get('isp'),
                        'org': data.get('as')
                    }
                    geo_cache.set(lookup_ip, mapped_data)
                    if canonical_ip != lookup_ip:
                        geo_cache.set(canonical_ip, mapped_data)
                    return mapped_data
        except Exception as e:
            print(f"IP2Location error: {e}")
            print("Falling back to ip-api.com...")

    # Priority 2: ip-api.com (Fallback)
    try:
        response = requests.get(f"http://ip-api.com/json/{lookup_ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as", timeout=2)
        if response.status_code == 200:
            data = response.json()
            if data.get('status') == 'success':
                geo_cache.set(lookup_ip, data)
                if canonical_ip != lookup_ip:
                    geo_cache.set(canonical_ip, data)
                return data
    except Exception as e:
        print(f"API Geolocation error for {lookup_ip}: {e}")
        
    return {'status': 'fail'}


def detect_region(ip: str) -> str:
    """Detect region from IP address"""
    data = get_api_location(ip)
    
    if data.get('status') == 'private':
        return "Local/Private"
        
    if data.get('status') == 'success':
        city = data.get('city', '')
        country = data.get('country', 'Unknown Country')
        if city:
            return f"{city}, {country}"
        return country
        
    return "Unknown"


def get_detailed_location(ip: str) -> dict:
    """Get detailed location information including country, city, coordinates"""
    location_info = {
        'country': 'Unknown',
        'city': 'Unknown', 
        'region': 'Unknown',
        'latitude': None,
        'longitude': None,
        'timezone': None
    }
    
    data = get_api_location(ip)
    
    if data.get('status') == 'private':
        location_info['country'] = 'Local/Private'
        location_info['region'] = 'Local/Private'
        return location_info
        
    if data.get('status') == 'success':
        location_info['country'] = data.get('country', 'Unknown')
        location_info['city'] = data.get('city', 'Unknown')
        location_info['region'] = data.get('regionName', 'Unknown')
        location_info['latitude'] = data.get('lat')
        location_info['longitude'] = data.get('lon')
        location_info['timezone'] = data.get('timezone')
    
    return location_info


def country_to_continent(country: str) -> str:
    """Map country names to continents"""
    if not country or country in ['Unknown', 'Local/Private']:
        return country
    
    # Comprehensive country to continent mapping
    continent_map = {
        # Asia
        'India': 'Asia',
        'China': 'Asia',
        'Japan': 'Asia',
        'South Korea': 'Asia',
        'Thailand': 'Asia',
        'Vietnam': 'Asia',
        'Singapore': 'Asia',
        'Malaysia': 'Asia',
        'Indonesia': 'Asia',
        'Philippines': 'Asia',
        'Bangladesh': 'Asia',
        'Pakistan': 'Asia',
        'Sri Lanka': 'Asia',
        'Nepal': 'Asia',
        'Myanmar': 'Asia',
        'Cambodia': 'Asia',
        'Laos': 'Asia',
        'Mongolia': 'Asia',
        'Kazakhstan': 'Asia',
        'Uzbekistan': 'Asia',
        'Kyrgyzstan': 'Asia',
        'Tajikistan': 'Asia',
        'Turkmenistan': 'Asia',
        'Afghanistan': 'Asia',
        'Iran': 'Asia',
        'Iraq': 'Asia',
        'Saudi Arabia': 'Asia',
        'United Arab Emirates': 'Asia',
        'Qatar': 'Asia',
        'Kuwait': 'Asia',
        'Bahrain': 'Asia',
        'Oman': 'Asia',
        'Yemen': 'Asia',
        'Jordan': 'Asia',
        'Lebanon': 'Asia',
        'Syria': 'Asia',
        'Israel': 'Asia',
        'Palestine': 'Asia',
        'Turkey': 'Asia',
        'Cyprus': 'Asia',
        'Georgia': 'Asia',
        'Armenia': 'Asia',
        'Azerbaijan': 'Asia',
        'Russia': 'Asia',
        'Taiwan': 'Asia',
        'Hong Kong': 'Asia',
        'Macau': 'Asia',
        'North Korea': 'Asia',
        'Brunei': 'Asia',
        'Maldives': 'Asia',
        'Bhutan': 'Asia',
        'Timor-Leste': 'Asia',
        
        # North America
        'United States': 'North America',
        'Canada': 'North America',
        'Mexico': 'North America',
        'Guatemala': 'North America',
        'Belize': 'North America',
        'El Salvador': 'North America',
        'Honduras': 'North America',
        'Nicaragua': 'North America',
        'Costa Rica': 'North America',
        'Panama': 'North America',
        'Cuba': 'North America',
        'Jamaica': 'North America',
        'Haiti': 'North America',
        'Dominican Republic': 'North America',
        'Bahamas': 'North America',
        'Barbados': 'North America',
        'Trinidad and Tobago': 'North America',
        'Grenada': 'North America',
        'Saint Lucia': 'North America',
        'Saint Vincent and the Grenadines': 'North America',
        'Antigua and Barbuda': 'North America',
        'Dominica': 'North America',
        'Saint Kitts and Nevis': 'North America',
        
        # Europe
        'United Kingdom': 'Europe',
        'Germany': 'Europe',
        'France': 'Europe',
        'Italy': 'Europe',
        'Spain': 'Europe',
        'Netherlands': 'Europe',
        'Belgium': 'Europe',
        'Switzerland': 'Europe',
        'Austria': 'Europe',
        'Sweden': 'Europe',
        'Norway': 'Europe',
        'Denmark': 'Europe',
        'Finland': 'Europe',
        'Iceland': 'Europe',
        'Ireland': 'Europe',
        'Portugal': 'Europe',
        'Poland': 'Europe',
        'Czech Republic': 'Europe',
        'Slovakia': 'Europe',
        'Hungary': 'Europe',
        'Romania': 'Europe',
        'Bulgaria': 'Europe',
        'Greece': 'Europe',
        'Croatia': 'Europe',
        'Slovenia': 'Europe',
        'Serbia': 'Europe',
        'Bosnia and Herzegovina': 'Europe',
        'Montenegro': 'Europe',
        'North Macedonia': 'Europe',
        'Albania': 'Europe',
        'Kosovo': 'Europe',
        'Estonia': 'Europe',
        'Latvia': 'Europe',
        'Lithuania': 'Europe',
        'Belarus': 'Europe',
        'Ukraine': 'Europe',
        'Moldova': 'Europe',
        'Luxembourg': 'Europe',
        'Monaco': 'Europe',
        'Liechtenstein': 'Europe',
        'San Marino': 'Europe',
        'Vatican City': 'Europe',
        'Malta': 'Europe',
        'Andorra': 'Europe',
        
        # South America
        'Brazil': 'South America',
        'Argentina': 'South America',
        'Chile': 'South America',
        'Peru': 'South America',
        'Colombia': 'South America',
        'Venezuela': 'South America',
        'Ecuador': 'South America',
        'Bolivia': 'South America',
        'Paraguay': 'South America',
        'Uruguay': 'South America',
        'Guyana': 'South America',
        'Suriname': 'South America',
        'French Guiana': 'South America',
        
        # Africa
        'Nigeria': 'Africa',
        'South Africa': 'Africa',
        'Egypt': 'Africa',
        'Kenya': 'Africa',
        'Ghana': 'Africa',
        'Morocco': 'Africa',
        'Algeria': 'Africa',
        'Tunisia': 'Africa',
        'Libya': 'Africa',
        'Sudan': 'Africa',
        'Ethiopia': 'Africa',
        'Uganda': 'Africa',
        'Tanzania': 'Africa',
        'Zimbabwe': 'Africa',
        'Zambia': 'Africa',
        'Botswana': 'Africa',
        'Namibia': 'Africa',
        'Angola': 'Africa',
        'Mozambique': 'Africa',
        'Madagascar': 'Africa',
        'Mauritius': 'Africa',
        'Seychelles': 'Africa',
        'Cameroon': 'Africa',
        'Ivory Coast': 'Africa',
        'Senegal': 'Africa',
        'Mali': 'Africa',
        'Burkina Faso': 'Africa',
        'Niger': 'Africa',
        'Chad': 'Africa',
        'Central African Republic': 'Africa',
        'Democratic Republic of the Congo': 'Africa',
        'Republic of the Congo': 'Africa',
        'Gabon': 'Africa',
        'Equatorial Guinea': 'Africa',
        'Rwanda': 'Africa',
        'Burundi': 'Africa',
        'Djibouti': 'Africa',
        'Somalia': 'Africa',
        'Eritrea': 'Africa',
        'Malawi': 'Africa',
        'Lesotho': 'Africa',
        'Swaziland': 'Africa',
        'Gambia': 'Africa',
        'Guinea-Bissau': 'Africa',
        'Guinea': 'Africa',
        'Sierra Leone': 'Africa',
        'Liberia': 'Africa',
        'Togo': 'Africa',
        'Benin': 'Africa',
        'Mauritania': 'Africa',
        'Cape Verde': 'Africa',
        'Comoros': 'Africa',
        'São Tomé and Príncipe': 'Africa',
        
        # Oceania
        'Australia': 'Oceania',
        'New Zealand': 'Oceania',
        'Papua New Guinea': 'Oceania',
        'Fiji': 'Oceania',
        'Solomon Islands': 'Oceania',
        'Vanuatu': 'Oceania',
        'Samoa': 'Oceania',
        'Tonga': 'Oceania',
        'Kiribati': 'Oceania',
        'Tuvalu': 'Oceania',
        'Nauru': 'Oceania',
        'Palau': 'Oceania',
        'Marshall Islands': 'Oceania',
        'Micronesia': 'Oceania',
        
        # Antarctica
        'Antarctica': 'Antarctica',
    }
    
    # Return mapped continent or the original country if not found
    return continent_map.get(country, country)


def parse_browser(user_agent: str) -> str:
    """Parse browser name and version from User-Agent string"""
    if not user_agent or user_agent == "unknown":
        return "Unknown"
    
    ua = user_agent.lower()
    
    # Check for common browsers (order matters - more specific first)
    if "edg/" in ua or "edge/" in ua:
        import re
        match = re.search(r'edg[e]?/(\d+[\.\d]*)', ua)
        version = match.group(1) if match else ""
        return f"Microsoft Edge ({version})" if version else "Microsoft Edge"
    
    if "opr/" in ua or "opera" in ua:
        import re
        match = re.search(r'(?:opr|opera)[/\s](\d+[\.\d]*)', ua)
        version = match.group(1) if match else ""
        return f"Opera ({version})" if version else "Opera"
    
    if "chrome" in ua and "chromium" not in ua:
        import re
        match = re.search(r'chrome/(\d+[\.\d]*)', ua)
        version = match.group(1) if match else ""
        return f"Chrome ({version})" if version else "Chrome"
    
    if "firefox" in ua:
        import re
        match = re.search(r'firefox/(\d+[\.\d]*)', ua)
        version = match.group(1) if match else ""
        return f"Firefox ({version})" if version else "Firefox"
    
    if "chromium" in ua:
        return "Chromium"

    if "safari" in ua and "chrome" not in ua:
        import re
        match = re.search(r'version/(\d+[\.\d]*)', ua)
        version = match.group(1) if match else ""
        return f"Safari ({version})" if version else "Safari"
    
    if "msie" in ua or "trident" in ua:
        import re
        match = re.search(r'(?:msie |rv:)(\d+[\.\d]*)', ua)
        version = match.group(1) if match else ""
        return f"Internet Explorer ({version})" if version else "Internet Explorer"

    return "Unknown Browser"


def parse_os(user_agent: str) -> str:
    """Parse operating system from User-Agent string"""
    if not user_agent or user_agent == "unknown":
        return "Unknown"
    
    ua = user_agent.lower()
    
    # Windows versions
    if "windows nt 10.0" in ua:
        if "windows nt 10.0; win64" in ua:
            return "Windows 10/11 x64"
        return "Windows 10/11"
    if "windows nt 6.3" in ua:
        return "Windows 8.1"
    if "windows nt 6.2" in ua:
        return "Windows 8"
    if "windows nt 6.1" in ua:
        return "Windows 7"
    if "windows nt 6.0" in ua:
        return "Windows Vista"
    if "windows nt 5.1" in ua or "windows xp" in ua:
        return "Windows XP"
    if "windows" in ua:
        return "Windows"
    
    # iOS (checked before macOS: iPhone/iPad UAs contain "like Mac OS X")
    if "iphone" in ua:
        import re
        match = re.search(r'iphone os (\d+[_\.]\d+)', ua)
        if match:
            version = match.group(1).replace('_', '.')
            return f"iOS {version} (iPhone)"
        return "iOS (iPhone)"
    if "ipad" in ua:
        return "iOS (iPad)"

    # macOS
    if "mac os x" in ua:
        import re
        match = re.search(r'mac os x (\d+[_\.]\d+)', ua)
        if match:
            version = match.group(1).replace('_', '.')
            return f"macOS {version}"
        return "macOS"

    # Android
    if "android" in ua:
        import re
        match = re.search(r'android (\d+[\.\d]*)', ua)
        if match:
            return f"Android {match.group(1)}"
        return "Android"
    
    # Linux distributions
    if "ubuntu" in ua:
        return "Ubuntu Linux"
    if "fedora" in ua:
        return "Fedora Linux"
    if "linux" in ua:
        return "Linux"
    
    # Chrome OS
    if "cros" in ua:
        return "Chrome OS"
    
    return "Unknown OS"


def normalize_isp(isp_name: str) -> str:
    """Normalize common ISP names to prevent duplicates in analytics"""
    if not isp_name or isp_name.lower() == 'unknown':
        return "Other/Unknown"
    
    name = isp_name.strip()
    # Remove trailing dot if exists
    if name.endswith('.'):
        name = name[:-1].strip()
        
    name_lower = name.lower()
    
    # Reliance Jio variations
    if "reliance jio" in name_lower or "reliancejio" in name_lower:
        return "Reliance Jio"
    
    # Airtel variations
    if "bharti airtel" in name_lower or "airtel" in name_lower:
        return "Bharti Airtel"
    
    # Vodafone Idea variations
    if "vodafone" in name_lower or "idea" in name_lower:
        return "Vi (Vodafone Idea)"
    
    # BSNL variations
    if "bsnl" in name_lower or "bharat sanchar" in name_lower:
        return "BSNL"
    
    # Tata Tele/Communications
    if "tata tele" in name_lower or "tata comm" in name_lower:
        return "Tata"
        
    return name


def get_isp_info(ip: str) -> dict:
    """Get ISP and hostname via DNS reverse lookup and API fallback with bounded TTL caching."""
    result = {
        'isp': 'Unknown',
        'hostname': 'Unknown',
        'org': 'Unknown'
    }

    ip_obj = _parse_ip_address(ip)
    if ip_obj is None:
        return result

    canonical_ip = str(ip_obj)
    cached = isp_cache.get(canonical_ip)
    if cached is not None:
        return cached

    lookup_ip = canonical_ip
    if not ip_obj.is_global:
        public_ip = _resolve_public_ip()
        if public_ip:
            lookup_ip = public_ip
            cached_public = isp_cache.get(lookup_ip)
            if cached_public is not None:
                isp_cache.set(canonical_ip, cached_public)
                return cached_public
        else:
            result['isp'] = 'Local Network'
            result['hostname'] = 'localhost'
            return result

    # Try DNS reverse lookup for hostname
    try:
        import socket
        hostname = socket.gethostbyaddr(lookup_ip)[0]
        result['hostname'] = hostname
        
        # Extract potential ISP from hostname
        parts = hostname.split('.')
        if len(parts) >= 2:
            result['isp'] = '.'.join(parts[-2:])
    except (socket.herror, socket.gaierror, socket.timeout):
        pass
    
    # Try ip-api.com for accurate ISP info
    try:
        import requests
        response = requests.get(f"http://ip-api.com/json/{lookup_ip}?fields=isp,org,as", timeout=2)
        if response.status_code == 200:
            data = response.json()
            if data.get('isp'):
                result['isp'] = normalize_isp(data['isp'])
            if data.get('org'):
                result['org'] = data['org']
    except Exception:
        pass
    isp_cache.set(lookup_ip, result)
    if canonical_ip != lookup_ip:
        isp_cache.set(canonical_ip, result)

    return result


def get_effective_tier(user_row):
    """
    Return the user's effective membership tier.
    Expired or unverifiable paid memberships fall back to free.
    """
    if not user_row:
        return "free"

    tier = user_row["membership_tier"] or "free"

    if tier == "free":
        return "free"

    expires_at = user_row["premium_expires_at"]

    if not expires_at:
        return "free"

    try:
        expiry = datetime.fromisoformat(
            expires_at.replace("Z", "+00:00")
        )

        # Treat naive timestamps as UTC.
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)

        if expiry <= datetime.now(timezone.utc):
            return "free"

    except (ValueError, TypeError, AttributeError):
        return "free"

    return tier
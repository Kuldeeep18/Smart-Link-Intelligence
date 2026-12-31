# DDoS Protection System
import os
import sqlite3
import time
from datetime import datetime, timedelta
from collections import OrderedDict
import threading
import hashlib
import logging
import math
from flask import Blueprint, render_template, request, redirect, url_for, flash, abort, g
from functools import wraps
from database import query_db, execute_db
from config import DATABASE, MEMBERSHIP_TIERS
from rate_limiter import MemoryRateLimitStore, _normalize_ip_key, create_rate_limit_store
from utils import hash_value, _env_int, get_effective_tier, utcnow

logger = logging.getLogger(__name__)

# Create Blueprint for DDoS protection routes
ddos_bp = Blueprint('ddos', __name__, url_prefix='/ddos-protection')

PROFILE_INT_BOUNDS = {
    'requests_per_ip_per_minute': (1, 100000),
    'requests_per_ip_per_hour': (1, 1000000),
    'requests_per_link_per_minute': (1, 1000000),
    'burst_threshold': (1, 100000),
    'suspicious_threshold': (1, 100000),
    'ddos_threshold': (2, 1000000),
    'health_kill_switch': (1, 100000),
    'detection_window_minutes': (1, 1440),
}

RAPID_CLICK_BOUNDS = (0.001, 60.0)


def _parse_int_in_range(raw_value, field_name, min_val, max_val):
    if isinstance(raw_value, bool) or raw_value is None:
        return None, f"{field_name} must be an integer between {min_val} and {max_val}"
    text = str(raw_value).strip()
    if not text:
        return None, f"{field_name} is required"
    try:
        value = int(text)
    except (ValueError, TypeError):
        return None, f"{field_name} must be a valid integer"
    if value < min_val or value > max_val:
        return None, f"{field_name} must be between {min_val} and {max_val}"
    return value, None


def _parse_float_in_range(raw_value, field_name, min_val, max_val):
    if isinstance(raw_value, bool) or raw_value is None:
        return None, f"{field_name} must be a finite number between {min_val} and {max_val}"
    text = str(raw_value).strip()
    if not text:
        return None, f"{field_name} is required"
    try:
        value = float(text)
    except (ValueError, TypeError):
        return None, f"{field_name} must be a valid number"
    if not math.isfinite(value) or value < min_val or value > max_val:
        return None, f"{field_name} must be a finite number between {min_val} and {max_val}"
    return value, None


def _validate_profile_form(form):
    """Validate security profile form inputs. Returns (values_dict, error_message)."""
    values = {}
    for field, (min_val, max_val) in PROFILE_INT_BOUNDS.items():
        raw = form.get(field)
        parsed, err = _parse_int_in_range(raw, field.replace('_', ' ').title(), min_val, max_val)
        if err:
            return None, err
        values[field] = parsed

    rapid, err = _parse_float_in_range(
        form.get('rapid_click_limit'),
        'Rapid Click Limit',
        RAPID_CLICK_BOUNDS[0],
        RAPID_CLICK_BOUNDS[1],
    )
    if err:
        return None, err
    values['rapid_click_limit'] = rapid

    if values['ddos_threshold'] <= values['suspicious_threshold']:
        return None, "DDoS threshold must be higher than suspicious threshold"

    return values, None


def _sanitize_profile_row(profile, defaults):
    """Validate stored SQLite profile values and safely fall back to defaults."""
    sanitized = defaults.copy()
    for field, (min_val, max_val) in PROFILE_INT_BOUNDS.items():
        try:
            raw = profile[field]
        except (KeyError, IndexError, TypeError):
            continue
        parsed, err = _parse_int_in_range(raw, field, min_val, max_val)
        if not err:
            sanitized[field] = parsed

    try:
        raw_rapid = profile['rapid_click_limit']
        parsed_rapid, err = _parse_float_in_range(
            raw_rapid,
            'rapid_click_limit',
            RAPID_CLICK_BOUNDS[0],
            RAPID_CLICK_BOUNDS[1],
        )
        if not err:
            sanitized['rapid_click_limit'] = parsed_rapid
    except (KeyError, IndexError, TypeError):
        pass

    if sanitized['ddos_threshold'] <= sanitized['suspicious_threshold']:
        sanitized['suspicious_threshold'] = defaults['suspicious_threshold']
        sanitized['ddos_threshold'] = defaults['ddos_threshold']

    return sanitized

def ddos_required(f):
    """Decorator to require DDoS protection feature (Elite Pro only)"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not g.get("user"):
            flash("Please log in to continue", "warning")
            return redirect(url_for("auth.login"))
            
        user_dict = dict(g.user)
        user_tier = get_effective_tier(user_dict)
        tier_data = MEMBERSHIP_TIERS.get(user_tier, MEMBERSHIP_TIERS["free"])
        if not tier_data.get("ddos_protection", False):
            flash("DDoS Protection is exclusive to Elite Pro members. Please upgrade to access this feature.", "warning")
            return redirect(url_for("main.index"))
            
        return f(*args, **kwargs)
    return decorated_function

class DDoSProtection:
    """Sliding-window per-IP rate limiting and DB-backed link DDoS protection.

    Uses the pluggable ``RateLimitStore`` backend configured via
    ``RATE_LIMIT_BACKEND`` (default: shared SQLite WAL table, with optional
    Redis and in-memory backends).
    """

    def __init__(
        self,
        database_path,
        max_cache_keys=None,
        cleanup_interval_seconds=60,
        *,
        backend=None,
        redis_url=None,
        store=None,
        clock=None,
    ):
        self.db_path = database_path
        self.rate_limits = {
            'requests_per_ip_per_minute': 60,
            'requests_per_ip_per_hour': 1000,
            'requests_per_link_per_minute': 500,
            'burst_threshold': 100,
            'suspicious_threshold': 10,
            'ddos_threshold': 50,
            'rapid_click_limit': 0.1,
            'health_kill_switch': 20,
            'detection_window_minutes': 5,
        }

        resolved_max = (
            max_cache_keys
            if max_cache_keys is not None
            else _env_int("DDOS_REQUEST_CACHE_MAX_KEYS", 10000, minimum=1)
        )
        self._max_cache_keys = max(1, int(resolved_max))
        self._cleanup_interval = timedelta(seconds=max(1, int(cleanup_interval_seconds)))
        self._last_cleanup = utcnow()
        if store is not None:
            self._store = store
        else:
            self._store = create_rate_limit_store(
                backend=backend,
                db_path=database_path,
                redis_url=redis_url,
                max_keys=self._max_cache_keys,
                cleanup_interval_seconds=cleanup_interval_seconds,
                window_resolver=lambda _key: 3600.0,
            )
        if clock is not None:
            self._clock = clock
        elif isinstance(self._store, MemoryRateLimitStore):
            self._clock = time.monotonic
        else:
            self._clock = time.time
        # Expose backing dict when running on MemoryRateLimitStore.
        self.request_cache = (
            self._store._buckets
            if isinstance(self._store, MemoryRateLimitStore)
            else OrderedDict()
        )
        self._cache_lock = threading.Lock()

    @property
    def store(self):
        return self._store
        
    def get_link_rules(self, link_id):
        """Get DDoS rules for a link (custom or default)"""
        # Default rules
        rules = self.rate_limits.copy()
        
        if not link_id:
            return rules
            
        try:
            # Get security_profile_id and user_id for the link
            link = query_db("SELECT security_profile_id, user_id FROM links WHERE id = ?", [link_id], one=True)
            
            profile = None
            if link:
                if link['security_profile_id']:
                    # Get the specific security profile settings
                    profile = query_db("SELECT * FROM security_profiles WHERE id = ?", [link['security_profile_id']], one=True)
                else:
                    # Fallback to user's default security profile
                    profile = query_db("SELECT * FROM security_profiles WHERE user_id = ? AND is_default = 1", [link['user_id']], one=True)
            
            if profile:
                rules = _sanitize_profile_row(profile, self.rate_limits)
        except Exception as e:
            print(f"Error fetching DDoS rules: {e}")
            
        return rules
        
        
    def check_rate_limit(self, ip_address, link_id=None):
        """Check if request should be rate limited."""
        now = float(self._clock())

        # Get rules for this link
        rules = self.get_link_rules(link_id)
        cache_key = f"ddos:ip:{_normalize_ip_key(ip_address)}"
        check_rules = [
            (cache_key, rules['requests_per_ip_per_minute'], 60.0),
            (cache_key, rules['requests_per_ip_per_hour'], 3600.0),
            (cache_key, rules['burst_threshold'], 10.0),
        ]

        allowed, _retry_after, _violated = self._store.check_and_record(
            check_rules,
            [cache_key],
            now,
            inclusive_limit=True,
            retention_window=3600.0,
        )

        if not allowed:
            if self._store.count(cache_key, now - 60.0) > rules['requests_per_ip_per_minute']:
                violation = ('rate_limit', 2, 'rate_limited')
            elif self._store.count(cache_key, now - 3600.0) > rules['requests_per_ip_per_hour']:
                violation = ('hourly_rate_limit', 2, 'rate_limited')
            elif self._store.count(cache_key, now - 10.0) > rules['burst_threshold']:
                violation = ('burst_attack', 4, 'burst_attack')
            else:
                violation = ('rate_limit', 2, 'rate_limited')

            event_type, severity, status = violation
            self._log_ddos_event(link_id, event_type, severity, ip_address)
            return False, status

        return True, 'allowed'
    
    def detect_ddos_attack(self, link_id):
        """Detect if link is under DDoS attack"""
        # Get rules for this link
        rules = self.get_link_rules(link_id)

        # Validate detection window as an integer between 1 and 1440 minutes
        raw_window = rules.get('detection_window_minutes', 5)
        window, err = _parse_int_in_range(raw_window, 'detection_window_minutes', 1, 1440)
        if err:
            window = self.rate_limits['detection_window_minutes']

        # Check recent suspicious activity using parameterized window
        recent_suspicious = query_db("""
            SELECT COUNT(*) as count
            FROM visits 
            WHERE link_id = ? 
            AND is_suspicious = 1 
            AND datetime(ts) > datetime('now', '-' || ? || ' minutes')
        """, [link_id, window], one=True)
        
        # Check request rate
        recent_requests = query_db("""
            SELECT COUNT(*) as count
            FROM visits 
            WHERE link_id = ? 
            AND datetime(ts) > datetime('now', '-1 minute')
        """, [link_id], one=True)
        
        suspicious_count = recent_suspicious['count'] if recent_suspicious else 0
        request_count = recent_requests['count'] if recent_requests else 0
        
        # DDoS Detection Logic
        if suspicious_count > rules['ddos_threshold']:
            return True, 'high_suspicious_activity', 5
        elif request_count > rules['requests_per_link_per_minute']:
            return True, 'high_request_rate', 4
        elif suspicious_count > rules['suspicious_threshold']:
            return True, 'moderate_suspicious_activity', 3
        
        return False, 'normal', 1
    
    def apply_protection(self, link_id, protection_level):
        """Apply protection measures based on severity"""
        
        if protection_level >= 5:
            # Level 5: Break the link (disable completely)
            execute_db("""
                UPDATE links 
                SET protection_level = ?, auto_disabled = 1, ddos_detected_at = ?
                WHERE id = ?
            """, [protection_level, utcnow().isoformat(), link_id])
            
            self._log_ddos_event(link_id, 'link_disabled', 5)
            self._notify_ddos_webhook(link_id, 'link_disabled', 5)
            return 'link_disabled'
            
        elif protection_level >= 4:
            # Level 4: Temporary disable (1 hour)
            execute_db("""
                UPDATE links 
                SET protection_level = ?, ddos_detected_at = ?
                WHERE id = ?
            """, [protection_level, utcnow().isoformat(), link_id])
            
            self._log_ddos_event(link_id, 'temporary_disable', 4)
            self._notify_ddos_webhook(link_id, 'temporary_disable', 4)
            return 'temporary_disabled'
            
        elif protection_level >= 3:
            # Level 3: Captcha required
            execute_db("""
                UPDATE links 
                SET protection_level = ?
                WHERE id = ?
            """, [protection_level, link_id])
            
            self._log_ddos_event(link_id, 'captcha_required', 3)
            self._notify_ddos_webhook(link_id, 'captcha_required', 3)
            return 'captcha_required'
        
        return 'normal'
    
    def is_link_protected(self, link_id):
        """Check if link has active protection"""
        link = query_db("""
            SELECT protection_level, auto_disabled, ddos_detected_at
            FROM links WHERE id = ?
        """, [link_id], one=True)
        
        if not link:
            return False, 'not_found'
        
        if link['auto_disabled']:
            return True, 'disabled'
        elif link['protection_level'] >= 4:
            # Check if temporary disable has expired
            if link['ddos_detected_at']:
                detected_time = datetime.fromisoformat(link['ddos_detected_at'])
                if utcnow() - detected_time > timedelta(hours=1):
                    # Reset protection level
                    self._reset_protection(link_id)
                    return False, 'normal'
            return True, 'temporary_disabled'
        elif link['protection_level'] >= 3:
            return True, 'captcha_required'
        
        return False, 'normal'
    
    def _cleanup_cache(self, now, max_probe=None):
        """Clean expired entries from request cache (bounded when max_probe is set)."""
        cutoff = now - timedelta(hours=1)
        keys = list(self.request_cache.keys())
        if max_probe is not None:
            keys = keys[:max_probe]
        for key in keys:
            kept = [req for req in self.request_cache.get(key, []) if req > cutoff]
            if kept:
                self.request_cache[key] = kept
            else:
                self.request_cache.pop(key, None)
    
    def _log_ddos_event(self, link_id, event_type, severity, ip_address=None):
        """Log DDoS event to database"""
        execute_db("""
            INSERT INTO ddos_events 
            (link_id, event_type, severity, ip_address, detected_at, protection_level)
            VALUES (?, ?, ?, ?, ?, ?)
        """, [link_id, event_type, severity, ip_address, 
              utcnow().isoformat(), severity])

    def _notify_ddos_webhook(self, link_id, event_type, protection_level):
        """Queue an SSRF-validated webhook alert for Elite Pro owners with webhooks enabled."""
        try:
            row = query_db(
                """
                SELECT l.id AS link_id, l.code, l.auto_disabled,
                       u.id AS user_id, u.membership_tier, u.is_premium,
                       u.premium_expires_at, u.ddos_webhook_url, u.ddos_webhook_enabled
                FROM links l
                JOIN users u ON l.user_id = u.id
                WHERE l.id = ?
                """,
                [link_id],
                one=True,
            )
            if not row:
                return
            owner = dict(row)
            if get_effective_tier(owner) != "elite_pro":
                return
            if not owner.get("ddos_webhook_enabled") or not owner.get("ddos_webhook_url"):
                return

            from webhook_alerts import enqueue_ddos_webhook

            payload = {
                "link_id": owner["link_id"],
                "link_code": owner["code"],
                "event_type": event_type,
                "protection_level": int(protection_level),
                "auto_disabled": bool(owner["auto_disabled"]),
            }
            enqueue_ddos_webhook(
                user_id=owner["user_id"],
                link_id=owner["link_id"],
                event_type=f"ddos.{event_type}",
                payload=payload,
                db_path=self.db_path,
            )
        except Exception:
            logger.warning(
                "Failed to enqueue DDoS webhook alert for link_id=%s event=%s",
                link_id,
                event_type,
                exc_info=True,
            )
    
    def _reset_protection(self, link_id):
        """Reset protection level for a link"""
        execute_db("""
            UPDATE links 
            SET protection_level = 0, ddos_detected_at = NULL
            WHERE id = ?
        """, [link_id])
    
    def get_protection_stats(self, link_id):
        """Get protection statistics for a link"""
        stats = query_db("""
            SELECT 
                event_type,
                COUNT(*) as count,
                MAX(detected_at) as last_event
            FROM ddos_events 
            WHERE link_id = ?
            GROUP BY event_type
            ORDER BY count DESC
        """, [link_id])
        
        if not stats:
            return []
            
        return [dict(row) for row in stats]

# DDoS Protection Routes
@ddos_bp.route('/')
@ddos_required
def ddos_protection_dashboard():
    """DDoS Protection Dashboard"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Get user's links with protection status
    links_with_protection = query_db(
        """
        SELECT l.*, 
               COALESCE(de.event_count, 0) as ddos_events,
               COALESCE(de.last_event, '') as last_ddos_event
        FROM links l
        LEFT JOIN (
            SELECT link_id, 
                   COUNT(*) as event_count,
                   MAX(detected_at) as last_event
            FROM ddos_events 
            GROUP BY link_id
        ) de ON l.id = de.link_id
        WHERE l.user_id = ?
        ORDER BY l.created_at DESC
        """,
        [g.user["id"]]
    )
    
    # Get recent DDoS events for user's links
    recent_events = query_db(
        """
        SELECT de.*, l.code, l.primary_url
        FROM ddos_events de
        JOIN links l ON de.link_id = l.id
        WHERE l.user_id = ?
        ORDER BY de.detected_at DESC
        LIMIT 20
        """,
        [g.user["id"]]
    )
    total_events = query_db(
        """
        SELECT COUNT(*) AS total
        FROM ddos_events de
        JOIN links l ON de.link_id = l.id
        WHERE l.user_id = ?
        """,
        [g.user["id"]],
        one=True
    )
    
    # Track DDoS dashboard view
    track_user_activity(g.user["id"], "view_ddos_dashboard", "Viewed DDoS protection dashboard")
    
    return render_template("ddos_protection.html", 
                         links=links_with_protection, 
                         recent_events=recent_events,
                         total_events=total_events["total"])


@ddos_bp.route('/recover/<int:link_id>', methods=["POST"])
@ddos_required
def recover_link(link_id):
    """Manually recover a DDoS-protected link"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Check if link belongs to current user
    link = query_db(
        "SELECT * FROM links WHERE id = ? AND user_id = ?",
        [link_id, g.user["id"]], one=True
    )
    
    if not link:
        flash("Link not found", "danger")
        return redirect(url_for("ddos.ddos_protection_dashboard"))
    
    # Reset protection level
    execute_db(
        """
        UPDATE links 
        SET protection_level = 0, auto_disabled = 0, ddos_detected_at = NULL, state = 'Active'
        WHERE id = ?
        """,
        [link_id]
    )

    # Clear suspicious flags from recent visits to prevent immediate re-blocking
    execute_db(
        "UPDATE visits SET is_suspicious = 0 WHERE link_id = ?",
        [link_id]
    )
    
    # Log recovery event
    execute_db(
        """
        INSERT INTO ddos_events 
        (link_id, event_type, severity, detected_at, protection_level)
        VALUES (?, ?, ?, ?, ?)
        """,
        [link_id, 'manual_recovery', 1, utcnow().isoformat(), 0]
    )
    
    track_user_activity(g.user["id"], "recover_link", f"Manually recovered link: {link['code']}")
    flash(f"Link '{link['code']}' has been recovered and is now active", "success")
    return redirect(url_for("ddos.ddos_protection_dashboard"))


def _event_for_display(event, link, last_recovery_at):
    """Return a ddos_events row as a dict that is safe to show in the stats page.

    The table stores the visitor's ``ip_address`` and has no hash or "resolved"
    column, so the page gets two derived fields instead:

    * ``ip_hash_short``: the first 8 characters of the SHA-256 of the address,
      or ``None`` when no address was recorded. The raw address is removed from
      the returned dict, so it can never reach the HTML.
    * ``status``: ``Recovered`` for a manual recovery, ``Resolved`` for an event
      that happened before the link's latest manual recovery, ``Active`` while
      the link is still protected, and ``Recorded`` otherwise.
    """
    view = dict(event)
    ip_address = view.pop("ip_address", None)
    view["ip_hash_short"] = hash_value(ip_address)[:8] if ip_address else None

    if view["event_type"] == "manual_recovery":
        view["status"] = "Recovered"
    elif last_recovery_at and view["detected_at"] < last_recovery_at:
        view["status"] = "Resolved"
    elif link["protection_level"] or link["auto_disabled"]:
        view["status"] = "Active"
    else:
        view["status"] = "Recorded"
    return view


@ddos_bp.route('/stats/<int:link_id>')
@ddos_required
def ddos_link_stats(link_id):
    """Get detailed DDoS statistics for a specific link"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Check if link belongs to current user
    link = query_db(
        "SELECT * FROM links WHERE id = ? AND user_id = ?",
        [link_id, g.user["id"]], one=True
    )
    
    if not link:
        abort(404)
    
    # Get protection statistics
    ddos_protection = DDoSProtection(DATABASE)
    stats = ddos_protection.get_protection_stats(link_id)
    
    # Get detailed events
    events = query_db(
        """
        SELECT * FROM ddos_events 
        WHERE link_id = ?
        ORDER BY detected_at DESC
        LIMIT 50
        """,
        [link_id]
    )
    
    last_recovery = query_db(
        """
        SELECT MAX(detected_at) AS detected_at FROM ddos_events
        WHERE link_id = ? AND event_type = 'manual_recovery'
        """,
        [link_id], one=True
    )
    last_recovery_at = last_recovery["detected_at"] if last_recovery else None
    events = [_event_for_display(event, link, last_recovery_at) for event in events]

    track_user_activity(g.user["id"], "view_ddos_stats", f"Viewed DDoS stats for link: {link['code']}")
    
    return render_template("ddos_link_stats.html", 
                         link=link, 
                         stats=stats, 
                         events=events)


@ddos_bp.route('/security-profiles')
@ddos_required
def security_profiles():
    """Manage security profiles"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    profiles = query_db(
        "SELECT * FROM security_profiles WHERE user_id = ? ORDER BY is_default DESC, profile_name ASC",
        [g.user["id"]]
    )
    
    track_user_activity(g.user["id"], "view_security_profiles", "Viewed security profiles")
    return render_template("security_profiles.html", profiles=profiles)


@ddos_bp.route('/security-profiles/create', methods=["POST"])
@ddos_required
def create_security_profile():
    """Create a new security profile"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    profile_name = request.form.get("profile_name", "").strip()

    if not profile_name:
        flash("Profile name is required", "danger")
        return redirect(url_for("ddos.security_profiles"))

    values, err = _validate_profile_form(request.form)
    if err:
        flash(err, "danger")
        return redirect(url_for("ddos.security_profiles"))

    # Limit to 5 profiles
    count = query_db("SELECT COUNT(*) as count FROM security_profiles WHERE user_id = ?", [g.user["id"]], one=True)["count"]
    if count >= 6: # 1 default + 5 custom
        flash("You can only have up to 5 custom security profiles", "warning")
        return redirect(url_for("ddos.security_profiles"))

    execute_db(
        """
        INSERT INTO security_profiles 
        (user_id, profile_name, requests_per_ip_per_minute, requests_per_ip_per_hour, 
         requests_per_link_per_minute, burst_threshold, suspicious_threshold, ddos_threshold,
         rapid_click_limit, health_kill_switch, detection_window_minutes, is_default)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        """,
        [
            g.user["id"],
            profile_name,
            values["requests_per_ip_per_minute"],
            values["requests_per_ip_per_hour"],
            values["requests_per_link_per_minute"],
            values["burst_threshold"],
            values["suspicious_threshold"],
            values["ddos_threshold"],
            values["rapid_click_limit"],
            values["health_kill_switch"],
            values["detection_window_minutes"],
        ]
    )
    
    track_user_activity(g.user["id"], "create_security_profile", f"Created security profile: {profile_name}")
    flash(f"Security profile '{profile_name}' created successfully", "success")
    return redirect(url_for("ddos.security_profiles"))


@ddos_bp.route('/security-profiles/update/<int:profile_id>', methods=["POST"])
@ddos_required
def update_security_profile(profile_id):
    """Update a security profile"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Check ownership
    profile = query_db("SELECT * FROM security_profiles WHERE id = ? AND user_id = ?", [profile_id, g.user["id"]], one=True)
    if not profile:
        flash("Profile not found", "danger")
        return redirect(url_for("ddos.security_profiles"))
        
    profile_name = request.form.get("profile_name", "").strip()

    if not profile_name:
        flash("Profile name is required", "danger")
        return redirect(url_for("ddos.security_profiles"))

    values, err = _validate_profile_form(request.form)
    if err:
        flash(err, "danger")
        return redirect(url_for("ddos.security_profiles"))

    execute_db(
        """
        UPDATE security_profiles 
        SET profile_name = ?, requests_per_ip_per_minute = ?, requests_per_ip_per_hour = ?,
            requests_per_link_per_minute = ?, burst_threshold = ?, suspicious_threshold = ?,
            ddos_threshold = ?, rapid_click_limit = ?, health_kill_switch = ?,
            detection_window_minutes = ?
        WHERE id = ?
        """,
        [
            profile_name,
            values["requests_per_ip_per_minute"],
            values["requests_per_ip_per_hour"],
            values["requests_per_link_per_minute"],
            values["burst_threshold"],
            values["suspicious_threshold"],
            values["ddos_threshold"],
            values["rapid_click_limit"],
            values["health_kill_switch"],
            values["detection_window_minutes"],
            profile_id,
        ]
    )
    
    track_user_activity(g.user["id"], "update_security_profile", f"Updated security profile: {profile_name}")
    flash(f"Security profile '{profile_name}' updated successfully", "success")
    return redirect(url_for("ddos.security_profiles"))


@ddos_bp.route('/security-profiles/delete/<int:profile_id>', methods=["POST"])
@ddos_required
def delete_security_profile(profile_id):
    """Delete a security profile"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Check ownership and not default
    profile = query_db("SELECT * FROM security_profiles WHERE id = ? AND user_id = ?", [profile_id, g.user["id"]], one=True)
    if not profile:
        flash("Profile not found", "danger")
    elif profile['is_default']:
        flash("Cannot delete the default profile", "danger")
    else:
        # Update links using this profile to use the default profile
        default_profile = query_db("SELECT id FROM security_profiles WHERE user_id = ? AND is_default = 1", [g.user["id"]], one=True)
        if default_profile:
            execute_db("UPDATE links SET security_profile_id = ? WHERE security_profile_id = ?", [default_profile['id'], profile_id])
            
        execute_db("DELETE FROM security_profiles WHERE id = ?", [profile_id])
        track_user_activity(g.user["id"], "delete_security_profile", f"Deleted security profile: {profile['profile_name']}")
        flash(f"Security profile '{profile['profile_name']}' deleted", "info")
        
    return redirect(url_for("ddos.security_profiles"))


@ddos_bp.route('/security-profiles/set-default/<int:profile_id>', methods=["POST"])
@ddos_required
def set_default_security_profile(profile_id):
    """Set a security profile as default"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Check ownership
    profile = query_db("SELECT * FROM security_profiles WHERE id = ? AND user_id = ?", [profile_id, g.user["id"]], one=True)
    if not profile:
        flash("Profile not found", "danger")
    else:
        # Reset all
        execute_db("UPDATE security_profiles SET is_default = 0 WHERE user_id = ?", [g.user["id"]])
        # Set new default
        execute_db("UPDATE security_profiles SET is_default = 1 WHERE id = ?", [profile_id])
        track_user_activity(g.user["id"], "set_default_security_profile", f"Set default security profile: {profile['profile_name']}")
        flash(f"Security profile '{profile['profile_name']}' is now the default", "success")
        
    return redirect(url_for("ddos.security_profiles"))

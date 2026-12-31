"""
Smart Link Intelligence - Database Utilities
Database connection, queries, and setup functions
"""

import os
import sqlite3
from datetime import datetime, timedelta, timezone
from flask import g
from config import DATABASE


BUSY_TIMEOUT_MS = 10_000


def connect_db(database=None):
    """Open a SQLite connection with the app's timeout settings."""
    conn = sqlite3.connect(
        DATABASE if database is None else database,
        timeout=BUSY_TIMEOUT_MS / 1000,
    )
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    return conn


def get_db():
    """Get database connection"""
    if "db" not in g:
        g.db = connect_db()
    return g.db


def query_db(query: str, args=None, one=False):
    """Execute database query"""
    cur = get_db().execute(query, args or [])
    rows = cur.fetchall()
    cur.close()
    return (rows[0] if rows else None) if one else rows


def execute_db(query: str, args=None):
    """Execute database command and return the affected row count."""
    db = get_db()
    cur = db.execute(query, args or [])
    db.commit()
    return cur.rowcount


def close_db(error):
    """Close database connection"""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def ensure_column(table_name, column_name, column_definition):
    """Ensure a column exists in a table"""
    conn = connect_db()
    try:
        conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_definition}")
        conn.commit()
        print(f"Added column {column_name} to {table_name}")
    except sqlite3.OperationalError as e:
        if "duplicate column name" not in str(e).lower():
            print(f"Error adding column {column_name} to {table_name}: {e}")
    finally:
        conn.close()


def ensure_db():
    """Ensure database and tables exist"""
    conn = connect_db()
    # WAL is a persistent database setting, so configure it once here
    # instead of on every request connection.
    conn.execute("PRAGMA journal_mode=WAL")

    # Users table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT UNIQUE,
            created_at TEXT DEFAULT (datetime('now')),
            is_premium INTEGER DEFAULT 0,
            premium_expires_at TEXT,
            membership_tier TEXT DEFAULT 'free',
            ddos_webhook_url TEXT,
            ddos_webhook_secret_enc TEXT,
            ddos_webhook_enabled INTEGER DEFAULT 0,
            ddos_webhook_updated_at TEXT
        )
    """)

    # Links table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS links (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE NOT NULL,
            primary_url TEXT NOT NULL,
            returning_url TEXT,
            cta_url TEXT,
            behavior_rule TEXT DEFAULT 'standard',
            created_at TEXT NOT NULL,
            state TEXT DEFAULT 'Active',
            user_id INTEGER NOT NULL,
            behavior_rule_id INTEGER,
            password_hash TEXT,
            protection_level INTEGER DEFAULT 0,
            auto_disabled INTEGER DEFAULT 0,
            ddos_detected_at TEXT,
            expires_at TEXT,
            max_clicks INTEGER,
            health_status TEXT,
            last_http_status INTEGER,
            last_health_check_at TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(behavior_rule_id) REFERENCES behavior_rules(id)
        )
    """)

    # Visits table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS visits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            link_id INTEGER NOT NULL,
            session_id TEXT NOT NULL,
            ip_hash TEXT NOT NULL,
            user_agent TEXT,
            ts TEXT NOT NULL,
            behavior TEXT,
            is_suspicious INTEGER DEFAULT 0,
            target_url TEXT,
            region TEXT,
            device TEXT,
            country TEXT,
            city TEXT,
            latitude REAL,
            longitude REAL,
            timezone TEXT,
            browser TEXT,
            os TEXT,
            isp TEXT,
            hostname TEXT,
            org TEXT,
            referrer TEXT,
            ip_address TEXT,
            FOREIGN KEY(link_id) REFERENCES links(id)
        )
    """)

    # Drop the legacy duplicate index names; the canonical indexes are
    # created with the other hot-path indexes below.
    conn.execute("DROP INDEX IF EXISTS idx_visits_link_ts")
    conn.execute("DROP INDEX IF EXISTS idx_visits_link_session")

    # Behavior rules table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS behavior_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            rule_name TEXT NOT NULL,
            returning_window_hours INTEGER DEFAULT 48,
            interested_threshold INTEGER DEFAULT 2,
            engaged_threshold INTEGER DEFAULT 3,
            requests_per_ip_per_minute INTEGER DEFAULT 60,
            requests_per_ip_per_hour INTEGER DEFAULT 1000,
            requests_per_link_per_minute INTEGER DEFAULT 500,
            burst_threshold INTEGER DEFAULT 100,
            suspicious_threshold INTEGER DEFAULT 10,
            ddos_threshold INTEGER DEFAULT 50,
            is_default INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # Security profiles table (elite_pro per-link DDoS thresholds)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS security_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            profile_name TEXT NOT NULL,
            requests_per_ip_per_minute INTEGER DEFAULT 60,
            requests_per_ip_per_hour INTEGER DEFAULT 1000,
            requests_per_link_per_minute INTEGER DEFAULT 500,
            burst_threshold INTEGER DEFAULT 100,
            suspicious_threshold INTEGER DEFAULT 10,
            ddos_threshold INTEGER DEFAULT 50,
            rapid_click_limit REAL DEFAULT 0.3,
            health_kill_switch INTEGER DEFAULT 5,
            detection_window_minutes INTEGER DEFAULT 5,
            is_default INTEGER DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # DDoS Events table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ddos_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            link_id INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            severity INTEGER NOT NULL,
            ip_address TEXT,
            detected_at TEXT NOT NULL,
            protection_level INTEGER DEFAULT 0,
            FOREIGN KEY(link_id) REFERENCES links(id)
        )
    """)

    # System settings table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS system_settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            setting_key TEXT UNIQUE NOT NULL,
            setting_value TEXT NOT NULL,
            updated_at TEXT DEFAULT (datetime('now'))
        )
    """)

    # Ensure additional columns exist
    ensure_column("links", "protection_level", "protection_level INTEGER DEFAULT 0")
    ensure_column("links", "auto_disabled", "auto_disabled INTEGER DEFAULT 0")
    ensure_column("links", "ddos_detected_at", "ddos_detected_at TEXT")
    ensure_column("links", "password_hash", "password_hash TEXT")
    ensure_column("users", "membership_tier", "membership_tier TEXT DEFAULT 'free'")
    ensure_column("users", "premium_expires_at", "premium_expires_at TEXT")
    ensure_column("users", "ddos_webhook_url", "ddos_webhook_url TEXT")
    ensure_column("users", "ddos_webhook_secret_enc", "ddos_webhook_secret_enc TEXT")
    ensure_column("users", "ddos_webhook_enabled", "ddos_webhook_enabled INTEGER DEFAULT 0")
    ensure_column("users", "ddos_webhook_updated_at", "ddos_webhook_updated_at TEXT")
    ensure_column("links", "expires_at", "expires_at TEXT")
    ensure_column("links", "max_clicks", "max_clicks INTEGER")
    ensure_column("links", "security_profile_id", "security_profile_id INTEGER")

    # Ensure links preview image and metadata columns
    ensure_column("links", "preview_image", "preview_image TEXT")
    ensure_column("links", "preview_title", "preview_title TEXT")
    ensure_column("links", "preview_description", "preview_description TEXT")

    # Manual pause flag (#61). Kept separately from "state" because visit-driven
    # state evaluation and DDoS recovery rewrite "state".
    ensure_column("links", "manually_paused", "manually_paused INTEGER DEFAULT 0")

    # Destination link health monitoring columns (#212)
    ensure_column("links", "health_status", "health_status TEXT")
    ensure_column("links", "last_http_status", "last_http_status INTEGER")
    ensure_column("links", "last_health_check_at", "last_health_check_at TEXT")

    # Ensure behavior_rules columns
    ensure_column("behavior_rules", "requests_per_ip_per_minute", "requests_per_ip_per_minute INTEGER DEFAULT 60")
    ensure_column("behavior_rules", "requests_per_ip_per_hour", "requests_per_ip_per_hour INTEGER DEFAULT 1000")
    ensure_column("behavior_rules", "requests_per_link_per_minute", "requests_per_link_per_minute INTEGER DEFAULT 500")
    ensure_column("behavior_rules", "burst_threshold", "burst_threshold INTEGER DEFAULT 100")
    ensure_column("behavior_rules", "suspicious_threshold", "suspicious_threshold INTEGER DEFAULT 10")
    ensure_column("behavior_rules", "ddos_threshold", "ddos_threshold INTEGER DEFAULT 50")
    
    # Notification dismissals table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS notification_dismissals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            notification_id INTEGER NOT NULL,
            dismissed_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(notification_id) REFERENCES notifications(id)
        )
    """)
    
    # Feedbacks table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS feedbacks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL,
            subject TEXT NOT NULL,
            message TEXT NOT NULL,
            submitted_at TEXT NOT NULL,
            status TEXT DEFAULT 'new',
            admin_response TEXT,
            responded_at TEXT,
            responded_by TEXT
        )
    """)
    
    # Per-user application preferences (Settings page)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS user_preferences (
            user_id INTEGER PRIMARY KEY,
            default_behavior TEXT NOT NULL DEFAULT 'standard',
            analytics_retention INTEGER NOT NULL DEFAULT 90,
            email_notifications INTEGER NOT NULL DEFAULT 1,
            auto_generate_codes INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        )
    """)

    # Indexes for hot-path queries
    conn.execute("CREATE INDEX IF NOT EXISTS idx_visits_link_id_ts ON visits(link_id, ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_visits_link_id_session_id ON visits(link_id, session_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_links_user_id_created_at ON links(user_id, created_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ddos_events_link_id_detected_at ON ddos_events(link_id, detected_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_notification_dismissals_user_id_notification_id ON notification_dismissals(user_id, notification_id)")

    # API keys table (stores only SHA-256 hashes, never plaintext tokens)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            key_prefix TEXT NOT NULL,
            key_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            last_used_at TEXT,
            revoked_at TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_key_hash ON api_keys(key_hash)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_api_keys_user_id ON api_keys(user_id)")

    # Shared sliding-window rate-limit entries (used by AuthRateLimiter and DDoSProtection)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS rate_limit_entries (
            bucket_key TEXT NOT NULL,
            ts REAL NOT NULL,
            expires_at REAL NOT NULL
        )
    """)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_rate_limit_key_ts "
        "ON rate_limit_entries(bucket_key, ts)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_rate_limit_expires_at "
        "ON rate_limit_entries(expires_at)"
    )

    conn.commit()
    conn.close()

# Defaults shown on the Settings page before a user saves anything.
# They match the values the form used to hard-code in the template.
DEFAULT_PREFERENCES = {
    "default_behavior": "standard",
    "analytics_retention": 90,
    "email_notifications": 1,
    "auto_generate_codes": 1,
}


def get_user_preferences(user_id):
    """Return a user's saved preferences, or the defaults if none saved."""
    row = query_db(
        "SELECT default_behavior, analytics_retention, email_notifications, "
        "auto_generate_codes FROM user_preferences WHERE user_id = ?",
        [user_id],
        one=True,
    )
    if row is None:
        return dict(DEFAULT_PREFERENCES)
    return {key: row[key] for key in DEFAULT_PREFERENCES}


def save_user_preferences(user_id, preferences):
    """Insert or update a user's preferences (one row per user)."""
    execute_db(
        """
        INSERT INTO user_preferences (
            user_id, default_behavior, analytics_retention,
            email_notifications, auto_generate_codes, updated_at
        ) VALUES (?, ?, ?, ?, ?, datetime('now'))
        ON CONFLICT(user_id) DO UPDATE SET
            default_behavior = excluded.default_behavior,
            analytics_retention = excluded.analytics_retention,
            email_notifications = excluded.email_notifications,
            auto_generate_codes = excluded.auto_generate_codes,
            updated_at = excluded.updated_at
        """,
        [
            user_id,
            preferences["default_behavior"],
            preferences["analytics_retention"],
            preferences["email_notifications"],
            preferences["auto_generate_codes"],
        ],
    )


def retention_cutoff(user_id):
    """Return the oldest retained visit timestamp, or None for forever.

    Users without a saved preferences row use the default retention.
    A retention of 0 or less means keep visits forever. The cutoff uses
    the space-separated format SQLite's datetime('now') produces.
    """
    if not user_id:
        return None
    retention = int(get_user_preferences(user_id)["analytics_retention"])
    if retention <= 0:
        return None
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
        days=retention
    )
    return cutoff.strftime("%Y-%m-%d %H:%M:%S")


def visit_retention_clause(user_id, column="ts"):
    """Return an SQL fragment and params keeping only retained visits.

    Stored timestamps may use a 'T' separator while the cutoff uses a
    space, so both sides are normalized before comparing; otherwise a
    visit on the cutoff date could be dropped up to a day early.
    """
    cutoff = retention_cutoff(user_id)
    if cutoff is None:
        return "", []
    return f" AND substr(replace({column}, 'T', ' '), 1, 19) >= ?", [cutoff]


def prune_expired_visits(user_id=None):
    """Delete visits older than each owner's analytics retention.

    A retention of 0 or less means keep visits forever, and users
    without a saved preferences row fall back to the default retention.
    With no user_id, every link owner is pruned. Returns the number of
    visits deleted.
    """
    if user_id is None:
        rows = query_db(
            "SELECT DISTINCT user_id FROM links WHERE user_id IS NOT NULL"
        )
        return sum(prune_expired_visits(row["user_id"]) for row in rows)

    cutoff = retention_cutoff(user_id)
    if cutoff is None:
        return 0
    return execute_db(
        "DELETE FROM visits "
        "WHERE substr(replace(ts, 'T', ' '), 1, 19) < ? AND link_id IN "
        "(SELECT id FROM links WHERE user_id = ?)",
        [cutoff, user_id],
    )


def get_user_webhook_config(user_id):
    """Return a user's safe webhook settings (never exposes the signing secret)."""
    row = query_db(
        "SELECT ddos_webhook_url, ddos_webhook_secret_enc, ddos_webhook_enabled, "
        "ddos_webhook_updated_at FROM users WHERE id = ?",
        [user_id],
        one=True,
    )
    if row is None:
        return {
            "url": "",
            "enabled": False,
            "has_secret": False,
            "updated_at": None,
        }
    return {
        "url": row["ddos_webhook_url"] or "",
        "enabled": bool(row["ddos_webhook_enabled"]),
        "has_secret": bool(row["ddos_webhook_secret_enc"]),
        "updated_at": row["ddos_webhook_updated_at"],
    }


def get_user_webhook_delivery_config(user_id, *, database=None):
    """Return decrypted webhook delivery config when enabled and valid, else None."""
    import logging

    if database is None:
        row = query_db(
            "SELECT ddos_webhook_url, ddos_webhook_secret_enc, ddos_webhook_enabled "
            "FROM users WHERE id = ?",
            [user_id],
            one=True,
        )
    else:
        conn = connect_db(database)
        try:
            row = conn.execute(
                "SELECT ddos_webhook_url, ddos_webhook_secret_enc, ddos_webhook_enabled "
                "FROM users WHERE id = ?",
                [user_id],
            ).fetchone()
        finally:
            conn.close()

    if not row or not row["ddos_webhook_enabled"]:
        return None
    url = (row["ddos_webhook_url"] or "").strip()
    secret_enc = row["ddos_webhook_secret_enc"]
    if not url or not secret_enc:
        return None

    from webhook_alerts import decrypt_webhook_secret

    try:
        secret = decrypt_webhook_secret(secret_enc)
    except Exception:
        logging.getLogger(__name__).warning(
            "Failed to decrypt DDoS webhook secret for user_id=%s",
            user_id,
            exc_info=True,
        )
        return None
    return {"url": url, "secret": secret, "enabled": True}


def save_user_webhook_config(user_id, url, enabled, secret_enc=None, *, clear_secret=False):
    """Save a user's DDoS webhook URL, enabled flag, and optional encrypted secret."""
    normalized_url = (url or "").strip() or None
    enabled_int = 1 if enabled else 0
    if clear_secret:
        execute_db(
            "UPDATE users SET ddos_webhook_url = ?, ddos_webhook_enabled = ?, "
            "ddos_webhook_secret_enc = NULL, ddos_webhook_updated_at = datetime('now') "
            "WHERE id = ?",
            [normalized_url, enabled_int, user_id],
        )
    elif secret_enc is not None:
        execute_db(
            "UPDATE users SET ddos_webhook_url = ?, ddos_webhook_enabled = ?, "
            "ddos_webhook_secret_enc = ?, ddos_webhook_updated_at = datetime('now') "
            "WHERE id = ?",
            [normalized_url, enabled_int, secret_enc, user_id],
        )
    else:
        execute_db(
            "UPDATE users SET ddos_webhook_url = ?, ddos_webhook_enabled = ?, "
            "ddos_webhook_updated_at = datetime('now') WHERE id = ?",
            [normalized_url, enabled_int, user_id],
        )


def delete_user_webhook_config(user_id):
    """Clear a user's DDoS webhook URL, encrypted secret, and disable alerts."""
    execute_db(
        "UPDATE users SET ddos_webhook_url = NULL, ddos_webhook_secret_enc = NULL, "
        "ddos_webhook_enabled = 0, ddos_webhook_updated_at = datetime('now') "
        "WHERE id = ?",
        [user_id],
    )

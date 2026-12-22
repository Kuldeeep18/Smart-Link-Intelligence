"""
Smart Link Intelligence - Database Utilities
Database connection, queries, and setup functions
"""

import os
import sqlite3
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
    # Enable WAL mode for better concurrency
    conn.execute("PRAGMA journal_mode=WAL")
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
    """Execute database command"""
    db = get_db()
    db.execute(query, args or [])
    db.commit()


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
            membership_tier TEXT DEFAULT 'free'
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

    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_visits_link_ts "
        "ON visits(link_id, ts)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_visits_link_session "
        "ON visits(link_id, session_id)"
    )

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
    ensure_column("users", "premium_expires_at", "premium_expires_at TEXT")
    ensure_column("links", "expires_at", "expires_at TEXT")
    ensure_column("links", "max_clicks", "max_clicks INTEGER")

    # Ensure users webhook columns (#97)
    ensure_column("users", "ddos_webhook_url", "ddos_webhook_url TEXT")
    ensure_column("users", "ddos_webhook_secret", "ddos_webhook_secret TEXT")
    ensure_column("users", "ddos_webhook_enabled", "ddos_webhook_enabled INTEGER DEFAULT 0")

    # Ensure links preview image and metadata columns
    ensure_column("links", "preview_image", "preview_image TEXT")
    ensure_column("links", "preview_title", "preview_title TEXT")
    ensure_column("links", "preview_description", "preview_description TEXT")

    # Manual pause flag (#61). Kept separately from "state" because visit-driven
    # state evaluation and DDoS recovery rewrite "state".
    ensure_column("links", "manually_paused", "manually_paused INTEGER DEFAULT 0")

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


def get_user_webhook_config(user_id):
    """Return non-sensitive webhook settings for display/API responses."""
    row = query_db(
        "SELECT ddos_webhook_url, ddos_webhook_enabled, "
        "CASE WHEN ddos_webhook_secret IS NOT NULL AND ddos_webhook_secret != '' THEN 1 ELSE 0 END AS has_secret "
        "FROM users WHERE id = ?",
        [user_id],
        one=True,
    )
    if row is None:
        return {"url": "", "enabled": False, "has_secret": False}
    return {
        "url": row["ddos_webhook_url"] or "",
        "enabled": bool(row["ddos_webhook_enabled"]),
        "has_secret": bool(row["has_secret"]),
    }


def get_user_webhook_delivery_config(user_id):
    """Internal helper returning decrypted webhook settings for event delivery."""
    from webhook_alerts import decrypt_webhook_secret

    row = query_db(
        "SELECT membership_tier, ddos_webhook_url, ddos_webhook_secret, ddos_webhook_enabled "
        "FROM users WHERE id = ?",
        [user_id],
        one=True,
    )
    if row is None:
        return None
    if row["membership_tier"] != "elite_pro" or not row["ddos_webhook_enabled"]:
        return None
    url = (row["ddos_webhook_url"] or "").strip()
    secret = decrypt_webhook_secret(row["ddos_webhook_secret"] or "")
    if not url or not secret:
        return None
    return {"url": url, "secret": secret}


def save_user_webhook_config(user_id, *, url=None, enabled=None, secret=None):
    """Update one or more DDoS webhook settings for a user."""
    fields = []
    args = []
    if url is not None:
        fields.append("ddos_webhook_url = ?")
        args.append(url)
    if enabled is not None:
        fields.append("ddos_webhook_enabled = ?")
        args.append(1 if enabled else 0)
    if secret is not None:
        from webhook_alerts import encrypt_webhook_secret
        fields.append("ddos_webhook_secret = ?")
        args.append(encrypt_webhook_secret(secret) if secret else "")
    if not fields:
        return
    args.append(user_id)
    execute_db(f"UPDATE users SET {', '.join(fields)} WHERE id = ?", args)


def delete_user_webhook_config(user_id):
    """Remove a user's DDoS webhook configuration."""
    execute_db(
        "UPDATE users SET ddos_webhook_url = NULL, ddos_webhook_secret = NULL, "
        "ddos_webhook_enabled = 0 WHERE id = ?",
        [user_id],
    )
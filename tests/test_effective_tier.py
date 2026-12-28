
import pytest
from utils import utcnow
from datetime import datetime, timedelta, timezone

from utils import get_effective_tier


def create_user(tier, expiry):
    return {
        "membership_tier": tier,
        "premium_expires_at": expiry
    }


def test_active_elite():
    expiry = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()
    user = create_user("elite", expiry)

    assert get_effective_tier(user) == "elite"


def test_active_elite_pro():
    expiry = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()
    user = create_user("elite_pro", expiry)

    assert get_effective_tier(user) == "elite_pro"


def test_expired_elite():
    expiry = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    user = create_user("elite", expiry)

    assert get_effective_tier(user) == "free"


def test_expired_elite_pro():
    expiry = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    user = create_user("elite_pro", expiry)

    assert get_effective_tier(user) == "free"


def test_missing_expiry():
    user = create_user("elite_pro", None)

    assert get_effective_tier(user) == "free"


def test_naive_future_expiry():
    expiry = (utcnow() + timedelta(days=10)).isoformat()
    user = create_user("elite", expiry)

    assert get_effective_tier(user) == "elite"


def test_naive_expired_timestamp():
    expiry = (utcnow() - timedelta(days=1)).isoformat()
    user = create_user("elite_pro", expiry)

    assert get_effective_tier(user) == "free"


def test_invalid_expiry():
    user = create_user("elite_pro", "invalid-date")

    assert get_effective_tier(user) == "free"


def test_free_user():
    user = create_user("free", None)

    assert get_effective_tier(user) == "free"

import sqlite3


def test_sqlite_row():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row

    conn.execute("""
        CREATE TABLE users (
            membership_tier TEXT,
            premium_expires_at TEXT
        )
    """)

    expiry = (
        datetime.now(timezone.utc) + timedelta(days=10)
    ).isoformat()

    conn.execute(
        "INSERT INTO users VALUES (?, ?)",
        ("elite_pro", expiry)
    )

    user = conn.execute(
        "SELECT * FROM users"
    ).fetchone()

    assert get_effective_tier(user) == "elite_pro"

    conn.close()
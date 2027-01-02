
"""Tests for subscription upgrade validation (issue #85)."""

from datetime import datetime, timezone

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from config import USER_SESSION_KEY
from database import execute_db, query_db


@pytest.fixture
def client():
    app = create_app()
    app.config.update({
        "TESTING": True,
        "PROPAGATE_EXCEPTIONS": False,
    })

    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def user_id(client):
    username = "subscription_test_user"

    with client.application.app_context():
        existing = query_db(
            "SELECT id FROM users WHERE username = ?",
            [username],
            one=True,
        )

        if existing:
            execute_db(
                "DELETE FROM user_activity WHERE user_id = ?",
                [existing["id"]],
            )
            execute_db(
                "DELETE FROM users WHERE id = ?",
                [existing["id"]],
            )

        execute_db(
            """
            INSERT INTO users
            (username, password_hash, email, is_premium, membership_tier)
            VALUES (?, ?, ?, 0, 'free')
            """,
            [
                username,
                generate_password_hash("Str0ng!pass"),
                "subscription_test@example.com",
            ],
        )

        uid = query_db(
            "SELECT id FROM users WHERE username = ?",
            [username],
            one=True,
        )["id"]

    with client.session_transaction() as sess:
        sess[USER_SESSION_KEY] = uid

    yield uid

    with client.application.app_context():
        execute_db(
            "DELETE FROM user_activity WHERE user_id = ?",
            [uid],
        )
        execute_db(
            "DELETE FROM users WHERE id = ?",
            [uid],
        )


def _get_user(client, uid):
    with client.application.app_context():
        return query_db(
            """
            SELECT is_premium, membership_tier, premium_expires_at
            FROM users WHERE id = ?
            """,
            [uid],
            one=True,
        )


@pytest.mark.parametrize("plan", ["elite", "elite_pro"])
def test_valid_subscription_plan_upgrades_user(client, user_id, plan):
    response = client.post(
        "/upgrade/process",
        data={"plan": plan},
    )

    assert response.status_code in (301, 302)

    user = _get_user(client, user_id)

    assert user["is_premium"] == 1
    assert user["membership_tier"] == plan
    assert user["premium_expires_at"] is not None


@pytest.mark.parametrize("plan", ["invalid", "free", "", "premium"])
def test_invalid_subscription_plan_is_rejected(client, user_id, plan):
    response = client.post(
        "/upgrade/process",
        data={"plan": plan},
    )

    assert response.status_code in (301, 302)
    assert response.location.endswith("/upgrade")

    user = _get_user(client, user_id)

    assert user["is_premium"] == 0
    assert user["membership_tier"] == "free"
    assert user["premium_expires_at"] is None

    with client.session_transaction() as sess:
        flashes = sess.get("_flashes", [])

    assert any(
        category == "danger" and "invalid" in message.lower()
        for category, message in flashes
    )
    assert all(category != "error" for category, _ in flashes)

    page = client.get(response.location)
    assert page.status_code == 200
    assert b"alert-danger" in page.data


def test_subscription_expiry_is_timezone_aware_utc(client, user_id):
    client.post(
        "/upgrade/process",
        data={"plan": "elite"},
    )

    user = _get_user(client, user_id)

    expiry = datetime.fromisoformat(user["premium_expires_at"])

    assert expiry.tzinfo is not None
    assert expiry.utcoffset().total_seconds() == 0
    assert expiry > datetime.now(timezone.utc)

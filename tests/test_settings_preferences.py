"""Tests for persisted /settings/preferences (issue #89)."""

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from config import USER_SESSION_KEY
from database import execute_db, get_user_preferences, query_db


@pytest.fixture
def client():
    app = create_app()
    app.config.update({"TESTING": True, "PROPAGATE_EXCEPTIONS": False})
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def user_id(client):
    with client.application.app_context():
        execute_db("DELETE FROM users WHERE username = 'pref_test_user'")
        execute_db(
            "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
            ["pref_test_user", generate_password_hash("Str0ng!pass"),
             "pref_test@example.com"],
        )
        uid = query_db(
            "SELECT id FROM users WHERE username = 'pref_test_user'", one=True
        )["id"]
    with client.session_transaction() as sess:
        sess[USER_SESSION_KEY] = uid
    yield uid
    with client.application.app_context():
        execute_db("DELETE FROM user_preferences WHERE user_id = ?", [uid])
        execute_db("DELETE FROM users WHERE id = ?", [uid])


def _saved(client, uid):
    with client.application.app_context():
        return get_user_preferences(uid)


def test_defaults_before_any_save(client, user_id):
    assert _saved(client, user_id) == {
        "default_behavior": "standard",
        "analytics_retention": 90,
        "email_notifications": 1,
        "auto_generate_codes": 1,
    }
    page = client.get("/settings")
    assert page.status_code == 200
    assert b'value="90" selected' in page.data


def test_preferences_round_trip_through_post_and_settings_page(client, user_id):
    response = client.post("/settings/preferences", data={
        "default_behavior": "progression",
        "analytics_retention": "365",
        # email_notifications unchecked -> absent from form data
        "auto_generate_codes": "on",
    })
    assert response.status_code in (301, 302)
    assert _saved(client, user_id) == {
        "default_behavior": "progression",
        "analytics_retention": 365,
        "email_notifications": 0,
        "auto_generate_codes": 1,
    }

    page = client.get("/settings")
    assert b'value="progression" selected' in page.data
    assert b'value="365" selected' in page.data


def test_second_save_updates_instead_of_duplicating(client, user_id):
    client.post("/settings/preferences", data={
        "default_behavior": "progression", "analytics_retention": "30",
        "email_notifications": "on",
    })
    client.post("/settings/preferences", data={
        "default_behavior": "standard", "analytics_retention": "0",
        "auto_generate_codes": "on",
    })
    with client.application.app_context():
        rows = query_db(
            "SELECT COUNT(*) AS c FROM user_preferences WHERE user_id = ?",
            [user_id], one=True,
        )["c"]
    assert rows == 1
    assert _saved(client, user_id)["analytics_retention"] == 0


@pytest.mark.parametrize("data", [
    {"default_behavior": "evil", "analytics_retention": "90"},
    {"default_behavior": "standard", "analytics_retention": "999"},
    {"default_behavior": "standard", "analytics_retention": "abc"},
])
def test_invalid_values_are_rejected_and_not_saved(client, user_id, data):
    client.post("/settings/preferences", data=data)
    # Nothing was stored, so defaults still apply.
    assert _saved(client, user_id)["default_behavior"] == "standard"
    assert _saved(client, user_id)["analytics_retention"] == 90

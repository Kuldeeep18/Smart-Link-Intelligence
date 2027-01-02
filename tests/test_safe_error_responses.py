"""Regression tests for safe JSON HTTP 500 error responses (issue #82)."""

import logging
import sqlite3

import pytest

import admin_panel
import config
import database
from routes import links as links_routes

INTERNAL_SENTINEL = "SENSITIVE_INTERNAL_DB_DETAIL_82"


def _login_admin(client):
    with client.session_transaction() as sess:
        sess[config.ADMIN_SESSION_KEY] = True


def _login_user(client, user_id):
    with client.session_transaction() as sess:
        sess[config.USER_SESSION_KEY] = user_id


def _seed_user(client, username="alice", email="alice@example.com"):
    with client.application.app_context():
        db = database.get_db()
        cur = db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            [username, email, "hash"],
        )
        db.commit()
        return cur.lastrowid


def _seed_feedback(client):
    with client.application.app_context():
        db = database.get_db()
        cur = db.execute(
            "INSERT INTO feedbacks (name, email, subject, message, submitted_at) "
            "VALUES (?, ?, ?, ?, datetime('now'))",
            ["Cara", "cara@example.com", "Subject", "Message"],
        )
        db.commit()
        return cur.lastrowid


def _seed_link(client, user_id, code="safe82"):
    with client.application.app_context():
        db = database.get_db()
        cur = db.execute(
            "INSERT INTO links (user_id, code, primary_url, created_at) "
            "VALUES (?, ?, ?, datetime('now'))",
            [user_id, code, "https://example.com"],
        )
        db.commit()
        return cur.lastrowid


@pytest.mark.parametrize(
    "path",
    [
        "/admin/api/stats/live",
        "/admin/api/activities/recent",
        "/admin/api/revenue/live",
    ],
)
def test_admin_live_api_500_hides_exception_details(client, monkeypatch, caplog, path):
    _login_admin(client)

    def failing_query(*args, **kwargs):
        raise sqlite3.OperationalError(INTERNAL_SENTINEL)

    monkeypatch.setattr(admin_panel, "query_db", failing_query)

    with caplog.at_level(logging.ERROR, logger=client.application.logger.name):
        response = client.get(path)

    assert response.status_code == 500
    assert response.get_json() == {
        "success": False,
        "error": "Internal server error",
    }
    assert INTERNAL_SENTINEL.encode() not in response.data
    assert any(
        record.levelno == logging.ERROR and record.exc_info is not None
        for record in caplog.records
    )
    assert INTERNAL_SENTINEL in caplog.text


def test_admin_delete_user_500_hides_exception_details(client, monkeypatch, caplog):
    _login_admin(client)
    user_id = _seed_user(client)

    def failing_execute(*args, **kwargs):
        raise sqlite3.OperationalError(INTERNAL_SENTINEL)

    monkeypatch.setattr(admin_panel, "execute_db", failing_execute)

    with caplog.at_level(logging.ERROR, logger=client.application.logger.name):
        response = client.post(f"/admin/users/{user_id}/delete")

    assert response.status_code == 500
    assert response.get_json() == {
        "success": False,
        "message": "Failed to delete user",
    }
    assert INTERNAL_SENTINEL.encode() not in response.data
    assert any(
        record.levelno == logging.ERROR and record.exc_info is not None
        for record in caplog.records
    )
    assert INTERNAL_SENTINEL in caplog.text


@pytest.mark.parametrize(
    ("action", "form_data", "expected_message"),
    [
        ("respond", {"response": "Thanks for reporting"}, "Failed to send response"),
        ("status", {"status": "closed"}, "Failed to update status"),
        ("delete", {}, "Failed to delete feedback"),
    ],
)
def test_admin_feedback_mutations_500_hide_exception_details(
    client, monkeypatch, caplog, action, form_data, expected_message
):
    _login_admin(client)
    feedback_id = _seed_feedback(client)

    def failing_execute(*args, **kwargs):
        raise sqlite3.OperationalError(INTERNAL_SENTINEL)

    monkeypatch.setattr(admin_panel, "execute_db", failing_execute)

    with caplog.at_level(logging.ERROR, logger=client.application.logger.name):
        response = client.post(
            f"/admin/feedbacks/{feedback_id}/{action}",
            data=form_data,
        )

    assert response.status_code == 500
    assert response.get_json() == {
        "success": False,
        "message": expected_message,
    }
    assert INTERNAL_SENTINEL.encode() not in response.data
    assert any(
        record.levelno == logging.ERROR and record.exc_info is not None
        for record in caplog.records
    )
    assert INTERNAL_SENTINEL in caplog.text


def test_delete_link_500_hides_exception_details(client, monkeypatch, caplog):
    user_id = _seed_user(client)
    link_id = _seed_link(client, user_id)
    _login_user(client, user_id)

    def failing_execute(*args, **kwargs):
        raise sqlite3.OperationalError(INTERNAL_SENTINEL)

    monkeypatch.setattr(links_routes, "execute_db", failing_execute)

    with caplog.at_level(logging.ERROR, logger=client.application.logger.name):
        response = client.post(f"/delete-link/{link_id}")

    assert response.status_code == 500
    assert response.get_json() == {
        "success": False,
        "message": "Failed to delete link",
    }
    assert INTERNAL_SENTINEL.encode() not in response.data
    assert any(
        record.levelno == logging.ERROR and record.exc_info is not None
        for record in caplog.records
    )
    assert INTERNAL_SENTINEL in caplog.text

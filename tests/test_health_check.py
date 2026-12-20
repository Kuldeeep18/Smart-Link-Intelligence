"""Tests for GET /health and SQLite busy_timeout (issue #90)."""

import sqlite3

import pytest

from app import create_app
from database import BUSY_TIMEOUT_MS, connect_db, execute_db, query_db
import routes.main as main_routes


@pytest.fixture
def client():
    app = create_app()
    app.config.update({"TESTING": True, "PROPAGATE_EXCEPTIONS": False})
    with app.test_client() as test_client:
        yield test_client


def test_connect_db_sets_busy_timeout(tmp_path):
    conn = connect_db(str(tmp_path / "health.db"))
    try:
        value = conn.execute("PRAGMA busy_timeout").fetchone()[0]
        assert value == BUSY_TIMEOUT_MS
        # row_factory is preserved for callers expecting sqlite3.Row
        conn.execute("CREATE TABLE t (id INTEGER)")
        conn.execute("INSERT INTO t VALUES (1)")
        row = conn.execute("SELECT id FROM t").fetchone()
        assert isinstance(row, sqlite3.Row)
        assert row["id"] == 1
    finally:
        conn.close()


def test_health_returns_ok_without_login(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json() == {"status": "ok", "database": "ok"}


def test_health_returns_503_without_leaking_error(client, monkeypatch):
    def broken_query(*args, **kwargs):
        raise sqlite3.OperationalError("secret internal detail")

    monkeypatch.setattr(main_routes, "query_db", broken_query)
    response = client.get("/health")
    assert response.status_code == 503
    assert response.get_json() == {"status": "error", "database": "unavailable"}
    assert b"secret internal detail" not in response.data


def test_health_is_exempt_from_maintenance_mode(client):
    # Flip maintenance on, check /health still answers, then restore
    # whatever value was there before so other tests are unaffected.
    with client.application.app_context():
        row = query_db(
            "SELECT setting_value FROM system_settings "
            "WHERE setting_key = 'maintenance_mode'",
            one=True,
        )
        previous = row["setting_value"] if row else None
        execute_db(
            "INSERT INTO system_settings (setting_key, setting_value) "
            "VALUES ('maintenance_mode', '1') "
            "ON CONFLICT(setting_key) DO UPDATE SET setting_value = '1'"
        )
    try:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.get_json()["status"] == "ok"
        # A normal page still redirects to maintenance while it is on.
        assert client.get("/").status_code in (301, 302)
    finally:
        with client.application.app_context():
            if previous is None:
                execute_db(
                    "DELETE FROM system_settings "
                    "WHERE setting_key = 'maintenance_mode'"
                )
            else:
                execute_db(
                    "UPDATE system_settings SET setting_value = ? "
                    "WHERE setting_key = 'maintenance_mode'",
                    [previous],
                )

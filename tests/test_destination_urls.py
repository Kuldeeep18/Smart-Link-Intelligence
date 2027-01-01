"""Regression coverage for destination URL normalization and legacy links (#50)."""

import socket
import sqlite3

import pytest

from utils import is_valid_http_url, normalize_destination_url


@pytest.mark.parametrize("url", [
    "javascript:alert(1)", "JaVaScRiPt:alert(1)", " data:text/html,example",
    "example.com/path", "//example.com", "ftp://example.com",
    "https://", "https://:443", "https://example.com:invalid",
    "https://example.com:65536", "https://[invalid",
    "\thttps://example.com", "https://example.com\n",
    "https://example.com/\x7f", "https://example.com/\x85",
    "https://example.com/a b", "https://example.com\\path",
    "https://example.com/" + "x" * 2048, None, 123,
])
def test_normalize_rejects_invalid_urls(url):
    assert normalize_destination_url(url) is None
    assert not is_valid_http_url(url)


@pytest.mark.parametrize("url", [
    "https://example.com/path?x=1#fragment",
    "http://example.org:8080",
    "HTTPS://EXAMPLE.COM",
    "https://[2001:db8::1]/",
])
def test_normalize_valid_urls(url):
    assert normalize_destination_url("  " + url + "  ") == url
    assert is_valid_http_url(url)
    assert not is_valid_http_url(" " + url)


@pytest.fixture
def user_link(client, monkeypatch):
    import database

    monkeypatch.setattr(
        "utils.socket.getaddrinfo",
        lambda host, port, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 80))
        ],
    )
    with sqlite3.connect(database.DATABASE) as conn:
        uid = conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier) "
            "VALUES ('testuser', 'test@example.org', 'hash', 'pro')"
        ).lastrowid
        lid = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, created_at) "
            "VALUES (?, 'existing', ?, ?, ?, datetime('now'))",
            (uid, "https://example.com", "https://example.com", "https://example.com"),
        ).lastrowid
    with client.session_transaction() as session:
        session["uid"] = uid
        session["username"] = "testuser"
    return database.DATABASE, lid


@pytest.mark.parametrize("field", ["primary_url", "returning_url", "cta_url", "preview_image_url"])
@pytest.mark.parametrize("value", ["JaVaScRiPt:alert(1)", "data:text/html,example", "example.com", "https://example.com\n", "https://example.com:bad"])
def test_create_rejects_invalid_fields(client, user_link, field, value):
    db, _ = user_link
    data = {"code": "newlink", "primary_url": "https://example.com", field: value}
    response = client.post("/create", data=data)
    assert response.status_code == 302
    with client.session_transaction() as session:
        assert any("http://" in message for _, message in session["_flashes"])
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM links WHERE code='newlink'").fetchone()[0] == 0


@pytest.mark.parametrize("field", ["primary_url", "returning_url", "cta_url", "preview_image_url"])
@pytest.mark.parametrize("value", ["javascript:alert(1)", "example.com", "https://example.com\n", "https://example.com:bad"])
def test_update_rejects_invalid_fields_without_writing(client, user_link, field, value):
    db, lid = user_link
    with sqlite3.connect(db) as conn:
        before = conn.execute("SELECT * FROM links WHERE id=?", (lid,)).fetchone()
    response = client.post("/update-link", json={
        "id": lid, "primary_url": "https://example.org", field: value,
    })
    assert response.status_code == 400
    assert "http://" in response.json["message"]
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT * FROM links WHERE id=?", (lid,)).fetchone() == before


def test_create_and_edit_normalize_http_urls(client, user_link):
    db, lid = user_link
    response = client.post("/create", data={
        "code": "newlink", "primary_url": "  https://example.org/path  ",
        "preview_image_url": " https://example.org/logo.png ",
    })
    assert response.status_code == 302
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT primary_url, preview_image FROM links WHERE code='newlink'").fetchone() == (
            "https://example.org/path", "https://example.org/logo.png",
        )
    response = client.post("/update-link", json={"id": lid, "primary_url": " http://example.org "})
    assert response.status_code == 200
    assert b'href="http://example.org"' in client.get("/links/existing").data


def test_legacy_destination_is_not_clickable_or_auto_redirected(client, user_link):
    db, lid = user_link
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE links SET primary_url=? WHERE id=?", ("javascript:alert(1)", lid))
    analytics = client.get("/links/existing")
    assert analytics.status_code == 200
    assert b'href="javascript:' not in analytics.data
    assert b"Visit Target URL" not in analytics.data
    assert b"Invalid target URL" in analytics.data
    for path in ("/r/existing?preview=1", "/r/existing"):
        preview = client.get(path, headers={"User-Agent": "Twitterbot"})
        assert preview.status_code == 200
        assert b'href="javascript:' not in preview.data
        assert b'http-equiv="refresh"' not in preview.data
        assert b"window.location.replace" not in preview.data
        assert b"Destination unavailable" in preview.data

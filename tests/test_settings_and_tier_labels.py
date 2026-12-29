"""Tests for issue #199: API key clipboard fallback and Elite Pro tier labels."""

from datetime import datetime, timedelta, timezone
import re

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from config import USER_SESSION_KEY
from database import execute_db, query_db


@pytest.fixture
def client():
    app = create_app()
    app.config.update({"TESTING": True, "PROPAGATE_EXCEPTIONS": False})
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def make_user(client):
    created_ids = []

    def _create(username, tier="free", expires_days=None):
        expiry = None
        if expires_days is not None:
            expiry = (datetime.now(timezone.utc) + timedelta(days=expires_days)).isoformat()
        with client.application.app_context():
            execute_db("DELETE FROM users WHERE username = ?", [username])
            execute_db(
                "INSERT INTO users (username, password_hash, email, membership_tier, premium_expires_at) "
                "VALUES (?, ?, ?, ?, ?)",
                [username, generate_password_hash("Str0ng!pass"), f"{username}@example.com", tier, expiry],
            )
            uid = query_db("SELECT id FROM users WHERE username = ?", [username], one=True)["id"]
        created_ids.append(uid)
        with client.session_transaction() as sess:
            sess[USER_SESSION_KEY] = uid
        return uid

    yield _create

    with client.application.app_context():
        for uid in created_ids:
            execute_db("DELETE FROM api_keys WHERE user_id = ?", [uid])
            execute_db("DELETE FROM users WHERE id = ?", [uid])


def _extract_copy_new_api_key_body(html):
    match = re.search(r"function\s+copyNewApiKey\s*\([^)]*\)\s*\{(?P<body>.*?)\n\}", html, re.S)
    assert match, "copyNewApiKey() function not found in /settings HTML"
    return match.group("body")


def test_settings_copy_new_api_key_delegates_to_shared_helper(client, make_user):
    make_user("tier_copy_user", tier="free")
    with client.session_transaction() as sess:
        sess["new_api_key"] = {"name": "CI Token", "token": "sli_test_token_value"}

    resp = client.get("/settings")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)

    assert 'id="newApiKeyToken"' in html
    assert 'onclick="copyNewApiKey()"' in html

    body = _extract_copy_new_api_key_body(html)
    assert "window.copyTextToClipboard" in body
    assert "navigator.clipboard" not in body


def test_elite_pro_labels_and_create_ad_enabled(client, make_user):
    make_user("tier_elite_pro_user", tier="elite_pro", expires_days=30)

    settings_resp = client.get("/settings")
    assert settings_resp.status_code == 200
    settings_html = settings_resp.get_data(as_text=True)

    assert "LinkPro Elite" not in settings_html
    assert "Elite Pro Member" in settings_html
    assert "Elite Pro Expires:" in settings_html
    assert '<span class="badge bg-primary text-white">Elite Pro</span>' in settings_html
    assert '<i class="bi bi-shield-fill-check me-2"></i>Elite Pro Member' in settings_html
    assert '<i class="bi bi-crown-fill me-2"></i>Elite Member' not in settings_html
    assert "Create Ad (Elite Pro)" not in settings_html
    assert re.search(
        r'<a\s+href="/create-ad"\s+class="btn btn-outline-primary">\s*'
        r'<i class="bi bi-megaphone me-2"></i>Create Ad\s*</a>',
        settings_html,
    )

    overview_resp = client.get("/analytics-overview")
    assert overview_resp.status_code == 200
    overview_html = overview_resp.get_data(as_text=True)
    assert "LinkPro Elite" not in overview_html
    assert '<i class="bi bi-shield-fill-check me-1"></i>Elite Pro' in overview_html
    assert '<i class="bi bi-shield-fill-check me-2"></i>Elite Pro Member' in overview_html


def test_elite_labels_and_create_ad_gated(client, make_user):
    make_user("tier_elite_user", tier="elite", expires_days=30)

    settings_resp = client.get("/settings")
    assert settings_resp.status_code == 200
    settings_html = settings_resp.get_data(as_text=True)

    assert "LinkPro Elite" not in settings_html
    assert "Elite Pro Member" not in settings_html
    assert "Elite Member" in settings_html
    assert "Elite Expires:" in settings_html
    assert '<span class="badge bg-warning text-dark">Elite</span>' in settings_html
    assert '<i class="bi bi-crown-fill me-2"></i>Elite Member' in settings_html
    assert 'class="btn btn-outline-secondary" disabled' in settings_html
    assert "Create Ad (Elite Pro)" in settings_html
    assert 'href="/create-ad" class="btn btn-outline-primary"' not in settings_html

    overview_resp = client.get("/analytics-overview")
    assert overview_resp.status_code == 200
    overview_html = overview_resp.get_data(as_text=True)
    assert "LinkPro Elite" not in overview_html
    assert '<i class="bi bi-crown-fill me-1"></i>Elite' in overview_html
    assert '<i class="bi bi-shield-fill-check me-1"></i>Elite Pro' not in overview_html


def test_free_labels_and_create_ad_gated(client, make_user):
    make_user("tier_free_user", tier="free")

    settings_resp = client.get("/settings")
    assert settings_resp.status_code == 200
    settings_html = settings_resp.get_data(as_text=True)

    assert "LinkPro Elite" not in settings_html
    assert "Free Account" in settings_html
    assert '<span class="badge bg-secondary">Free</span>' in settings_html
    assert "Upgrade to Elite" in settings_html
    assert 'class="btn btn-outline-secondary" disabled' in settings_html
    assert "Create Ad (Elite Pro)" in settings_html
    assert 'href="/create-ad" class="btn btn-outline-primary"' not in settings_html

    overview_resp = client.get("/analytics-overview")
    assert overview_resp.status_code == 200
    overview_html = overview_resp.get_data(as_text=True)
    assert "LinkPro Elite" not in overview_html
    assert '<i class="bi bi-shield-fill-check me-1"></i>Elite Pro' not in overview_html

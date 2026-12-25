"""Regression coverage for app-wide security response defaults (issue #158)."""

import pytest
from flask import jsonify

from app import create_app


@pytest.fixture
def app():
    application = create_app()
    application.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)

    @application.get('/__test_security_override')
    def override():
        return jsonify(ok=True), 200, {
            'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'no-referrer',
            'Strict-Transport-Security': 'max-age=600',
        }

    return application


@pytest.mark.parametrize(('path', 'status'), [
    ('/', 200),
    ('/health', 200),
    ('/dashboard', 302),
    ('/static/css/base.css', 200),
    ('/__missing_security_headers_page', 404),
])
def test_security_headers_on_responses(app, path, status):
    response = app.test_client().get(path)
    assert response.status_code == status
    assert response.headers['X-Content-Type-Options'] == 'nosniff'
    assert response.headers['X-Frame-Options'] == 'SAMEORIGIN'
    assert response.headers['Referrer-Policy'] == 'strict-origin-when-cross-origin'
    assert response.headers['Permissions-Policy'] == 'camera=(), microphone=(), geolocation=()'
    assert 'Strict-Transport-Security' not in response.headers


@pytest.mark.parametrize('secure', [False, True])
def test_hsts_follows_secure_session_config(app, secure):
    app.config['SESSION_COOKIE_SECURE'] = secure
    response = app.test_client().get('/health', base_url='https://localhost' if secure else 'http://localhost')
    assert response.status_code == 200
    if secure:
        assert response.headers['Strict-Transport-Security'] == 'max-age=31536000'
    else:
        assert 'Strict-Transport-Security' not in response.headers


def test_route_specific_security_headers_are_preserved(app):
    app.config['SESSION_COOKIE_SECURE'] = True
    response = app.test_client().get('/__test_security_override', base_url='https://localhost')
    assert response.headers['X-Frame-Options'] == 'DENY'
    assert response.headers['Referrer-Policy'] == 'no-referrer'
    assert response.headers['Strict-Transport-Security'] == 'max-age=600'
    assert response.headers['X-Content-Type-Options'] == 'nosniff'

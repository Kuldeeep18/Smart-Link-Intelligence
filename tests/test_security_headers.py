"""Regression coverage for app-wide security response defaults (issue #158)."""

import pytest
from flask import jsonify

from app import DEFAULT_CONTENT_SECURITY_POLICY, create_app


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
            'Content-Security-Policy': "default-src 'none'",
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
    assert response.headers['Content-Security-Policy'] == DEFAULT_CONTENT_SECURITY_POLICY
    assert 'Strict-Transport-Security' not in response.headers


def test_default_csp_allows_required_cdns_and_blocks_plugins():
    csp = DEFAULT_CONTENT_SECURITY_POLICY
    directives = {
        part.strip().split(' ', 1)[0]: part.strip().split(' ', 1)[1]
        for part in csp.split(';')
        if part.strip()
    }
    assert directives['default-src'] == "'self'"
    assert "'self'" in directives['script-src']
    assert 'https://cdn.jsdelivr.net' in directives['script-src']
    assert 'https://cdnjs.cloudflare.com' in directives['script-src']
    assert 'https://unpkg.com' in directives['script-src']
    assert "'unsafe-eval'" not in directives['script-src']
    assert 'https://fonts.googleapis.com' in directives['style-src']
    assert 'https://fonts.gstatic.com' in directives['font-src']
    assert directives['object-src'] == "'none'"
    assert directives['base-uri'] == "'self'"
    assert directives['form-action'] == "'self'"
    assert directives['frame-ancestors'] == "'self'"


def test_csp_can_be_overridden_via_app_config(app):
    app.config['CONTENT_SECURITY_POLICY'] = "default-src 'self'; object-src 'none'"
    response = app.test_client().get('/health')
    assert response.headers['Content-Security-Policy'] == "default-src 'self'; object-src 'none'"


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
    assert response.headers['Content-Security-Policy'] == "default-src 'none'"
    assert response.headers['X-Content-Type-Options'] == 'nosniff'

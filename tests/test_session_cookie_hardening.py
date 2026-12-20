"""Tests for session-cookie hardening and the default-secret guard (#93)."""

import logging
import os
import subprocess
import sys

import pytest
from flask import session

import config
from app import create_app

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _config_value_from_fresh_process(env_overrides, expression):
    """Evaluate *expression* against config in a new interpreter.

    Cookie/secret settings are read from the environment at import time, so
    env-controlled behaviour can only be checked in a fresh process.
    """
    env = {
        key: value
        for key, value in os.environ.items()
        if key
        not in {
            "FLASK_SECRET",
            "REQUIRE_FLASK_SECRET",
            "FLASK_SECRET_STRICT",
            "SESSION_COOKIE_SECURE",
        }
    }
    env.update(env_overrides)
    env["PYTHONPATH"] = REPO_ROOT
    result = subprocess.run(
        [sys.executable, "-c", f"import config; print({expression})"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


# --- config defaults -------------------------------------------------------


def test_flask_config_sets_httponly_and_samesite():
    assert config.FLASK_CONFIG["SESSION_COOKIE_HTTPONLY"] is True
    assert config.FLASK_CONFIG["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_secure_cookie_off_by_default_for_local_http():
    value = _config_value_from_fresh_process(
        {}, "config.FLASK_CONFIG['SESSION_COOKIE_SECURE']"
    )
    assert value == "False"


@pytest.mark.parametrize("raw", ["1", "true", "yes", "on", " TRUE "])
def test_secure_cookie_enabled_via_env(raw):
    value = _config_value_from_fresh_process(
        {"SESSION_COOKIE_SECURE": raw},
        "config.FLASK_CONFIG['SESSION_COOKIE_SECURE']",
    )
    assert value == "True"


def test_secure_cookie_stays_off_for_falsey_env():
    value = _config_value_from_fresh_process(
        {"SESSION_COOKIE_SECURE": "0"},
        "config.FLASK_CONFIG['SESSION_COOKIE_SECURE']",
    )
    assert value == "False"


# --- default-secret guard --------------------------------------------------


def test_real_secret_passes_even_in_strict_mode(caplog):
    with caplog.at_level(logging.WARNING, logger="config"):
        assert config.validate_secret_key("a-real-random-secret", strict=True)
    assert caplog.records == []


def test_default_secret_warns_in_production_like_run(caplog):
    with caplog.at_level(logging.WARNING, logger="config"):
        ok = config.validate_secret_key(
            config.DEFAULT_FLASK_SECRET, strict=False
        )
    assert ok is False
    assert len(caplog.records) == 1
    assert "FLASK_SECRET is not set" in caplog.records[0].getMessage()


@pytest.mark.parametrize("kwargs", [{"debug": True}, {"testing": True}])
def test_default_secret_is_quiet_in_debug_and_testing(kwargs, caplog):
    with caplog.at_level(logging.WARNING, logger="config"):
        ok = config.validate_secret_key(
            config.DEFAULT_FLASK_SECRET, strict=False, **kwargs
        )
    assert ok is False
    assert caplog.records == []


@pytest.mark.parametrize("secret", [config.DEFAULT_FLASK_SECRET, "", None])
def test_strict_mode_refuses_default_or_missing_secret(secret):
    with pytest.raises(RuntimeError, match="Refusing to start"):
        config.validate_secret_key(secret, strict=True)


def test_strict_mode_read_from_env():
    value = _config_value_from_fresh_process(
        {"REQUIRE_FLASK_SECRET": "1"}, "config.STRICT_FLASK_SECRET"
    )
    assert value == "True"


# --- actual Set-Cookie header via test_client ------------------------------


@pytest.fixture
def app():
    application = create_app()
    application.config.update({"TESTING": True})

    @application.route("/__test_set_session")
    def _set_session():
        session["probe"] = "1"
        return "ok"

    return application


def _session_cookie_header(app):
    response = app.test_client().get("/__test_set_session")
    assert response.status_code == 200
    headers = response.headers.getlist("Set-Cookie")
    matches = [h for h in headers if h.startswith("smartlink_session=")]
    assert matches, f"no session cookie in {headers!r}"
    return matches[0]


def test_session_cookie_has_httponly_and_samesite(app):
    cookie = _session_cookie_header(app)
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_session_cookie_not_secure_by_default(app):
    app.config["SESSION_COOKIE_SECURE"] = False
    assert "Secure" not in _session_cookie_header(app)


def test_session_cookie_secure_when_enabled(app):
    app.config["SESSION_COOKIE_SECURE"] = True
    assert "Secure" in _session_cookie_header(app)

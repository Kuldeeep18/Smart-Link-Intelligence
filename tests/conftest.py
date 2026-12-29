"""Shared pytest fixtures that keep tests away from the real database."""

import os
import tempfile

import pytest

# `import app` builds an application (and a database) at import time, so point
# SMARTLINK_DB somewhere disposable before any test module can import it.
_import_dir = tempfile.TemporaryDirectory()
os.environ["SMARTLINK_DB"] = os.path.join(_import_dir.name, "import.db")


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Flask test client backed by a fresh database for each test."""
    import admin_panel
    import app as app_module
    import config
    import database
    import ddos_protection
    from routes import links

    db_path = str(tmp_path / "test.db")
    monkeypatch.setenv("SMARTLINK_DB", db_path)
    # These modules copied the path when they were imported.
    for module in (config, database, app_module, admin_panel, ddos_protection, links):
        monkeypatch.setattr(module, "DATABASE", db_path)

    flask_app = app_module.create_app()
    flask_app.config["TESTING"] = True
    return flask_app.test_client()

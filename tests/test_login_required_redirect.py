import pytest
from app import create_app


@pytest.fixture
def client():
    app = create_app()
    app.config.update(TESTING=True, PROPAGATE_EXCEPTIONS=False, SESSION_COOKIE_SECURE=False)
    with app.test_client() as client:
        yield client


@pytest.mark.parametrize("path", ["/dashboard", "/settings", "/notifications"])
def test_logged_out_visit_redirects_to_login(client, path):
    response = client.get(path)

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")

    with client.session_transaction() as sess:
        flashes = sess.get("_flashes", [])
    assert ("warning", "Please log in to continue") in flashes
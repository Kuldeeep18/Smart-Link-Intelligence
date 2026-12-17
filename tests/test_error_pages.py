
import pytest
from app import create_app


@pytest.fixture
def client():
    app = create_app()

    app.config.update({
        "TESTING": True,
        "PROPAGATE_EXCEPTIONS": False
    })

    with app.test_client() as client:
        yield client


def test_404_error_page(client):
    response = client.get("/this-page-does-not-exist")

    assert response.status_code == 404
    assert b"404" in response.data
    assert b"Page Not Found" in response.data


def test_500_error_page(client):
    app = client.application

    @app.route("/test-server-error")
    def test_server_error():
        raise Exception("Test server error")

    response = client.get("/test-server-error")

    assert response.status_code == 500
    assert b"500" in response.data
    assert b"Internal Server Error" in response.data

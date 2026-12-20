import os
import pytest
from app import create_app


@pytest.fixture
def client(tmp_path):
    app = create_app()

    app.config.update({
        "TESTING": True,
        "PROPAGATE_EXCEPTIONS": False,
        "UPLOAD_FOLDER": str(tmp_path)
    })

    with app.test_client() as client:
        yield client


def test_valid_uploaded_file_returns_200(client, tmp_path):
    file_path = tmp_path / "test_image.png"
    file_path.write_bytes(b"test file content")

    response = client.get("/uploads/test_image.png")

    assert response.status_code == 200
    assert response.data == b"test file content"


def test_invalid_filename_returns_404(client):
    response = client.get("/uploads/..%5Csecret.txt")

    assert response.status_code == 404


def test_missing_uploaded_file_returns_404(client):
    response = client.get("/uploads/missing_file.png")

    assert response.status_code == 404


def test_missing_brochure_returns_404(client, tmp_path, monkeypatch):
    original_isfile = os.path.isfile

    def mock_isfile(path):
        if os.path.basename(path) == "brochure.pdf":
            return False
        return original_isfile(path)

    monkeypatch.setattr("routes.main.os.path.isfile", mock_isfile)

    response = client.get("/brochure")

    assert response.status_code == 404
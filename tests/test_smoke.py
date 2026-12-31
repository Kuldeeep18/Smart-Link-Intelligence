"""Smoke tests for the main user flows."""

import database


def test_home_page_loads(client):
    response = client.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "dQw4w9WgXcQ" not in html
    assert "screenshot_dashboard.png" in html
    assert "screenshot_analytics_overview.png" in html


def test_dashboard_requires_login(client):
    response = client.get("/dashboard")

    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_signup_then_create_link(client):
    password = "Sm0ke-Test!pass"
    signup = client.post("/signup", data={
        "username": "smoketester",
        "email": "smoke@example.com",
        "password": password,
        "confirm_password": password,
        "terms": "on",
    })
    assert signup.status_code == 302  # signup also logs the user in

    created = client.post("/create", data={"primary_url": "https://example.com"})
    assert created.status_code in (200, 302)

    with client.application.app_context():
        link = database.query_db(
            "SELECT * FROM links WHERE primary_url = ?",
            ["https://example.com"],
            one=True,
        )
    assert link is not None


def test_unknown_short_code_returns_404(client):
    assert client.get("/r/does-not-exist").status_code == 404

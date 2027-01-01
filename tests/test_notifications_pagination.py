"""Pagination tests for /notifications (issue #91)."""

import re
import sqlite3

import pytest

import database

INSERT = (
    "INSERT INTO notifications (message, target_user_id, target_group, created_at) "
    "VALUES (?, ?, ?, ?)"
)


def run_sql(sql, params=()):
    conn = sqlite3.connect(database.DATABASE)
    with conn:
        row_id = conn.execute(sql, params).lastrowid
    conn.close()
    return row_id


def add_user(name):
    return run_sql(
        "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
        (name, f"{name}@example.com", "hash"),
    )


@pytest.fixture
def user_id(client):
    uid = add_user("alice")
    with client.session_transaction() as sess:
        sess["uid"] = uid
        sess["username"] = "alice"
    return uid


def add_notes(count, created_at=None):
    """Add site-wide notes; a higher number is newer unless created_at is set."""
    return [
        run_sql(INSERT, (f"note-{i:03d}", None, "all",
                         created_at or f"2026-01-01 10:{i:02d}:00"))
        for i in range(1, count + 1)
    ]


def load(client, query=""):
    response = client.get(f"/notifications{query}")
    assert response.status_code == 200
    return response.get_data(as_text=True)


def shown(html):
    return [int(n) for n in re.findall(r"note-(\d{3})", html)]


def newest(first, last):
    return list(range(first, last - 1, -1))


def test_zero_notifications(client, user_id):
    html = load(client)
    assert "No notifications yet" in html
    assert "0 total" in html
    assert "?page=" not in html


def test_exactly_one_full_page(client, user_id):
    add_notes(15)
    html = load(client)
    assert shown(html) == newest(15, 1)
    assert "15 total" in html
    assert "?page=" not in html


def test_sixteen_split_across_two_pages(client, user_id):
    add_notes(16)
    first = load(client)
    second = load(client, "?page=2")
    assert shown(first) == newest(16, 2)
    assert shown(second) == [1]
    assert "16 total" in first and "16 total" in second
    assert "/notifications?page=2" in first
    assert "/notifications?page=1" in second


@pytest.mark.parametrize("value", ["abc", "", "1.5", "0", "-1"])
def test_invalid_page_shows_first_page(client, user_id, value):
    add_notes(16)
    assert shown(load(client, f"?page={value}")) == newest(16, 2)


@pytest.mark.parametrize("value", ["3", "999", "9" * 30])
def test_too_large_page_shows_last_page(client, user_id, value):
    add_notes(16)
    assert shown(load(client, f"?page={value}")) == [1]


def test_hidden_notifications_are_not_listed_or_counted(client, user_id):
    ids = add_notes(17)
    other = add_user("bob")
    run_sql(INSERT, ("note-900", other, "private", "2026-02-01 00:00:00"))
    run_sql(INSERT, ("note-901", None, "elite", "2026-02-01 00:00:00"))
    run_sql(
        "INSERT INTO notification_dismissals (user_id, notification_id) VALUES (?, ?)",
        (user_id, ids[-1]),
    )
    html = load(client)
    assert shown(html) == newest(16, 2)
    assert "16 total" in html


def test_equal_timestamps_are_ordered_by_id(client, user_id):
    add_notes(16, created_at="2026-01-01 10:00:00")
    assert shown(load(client)) == newest(16, 2)
    assert shown(load(client, "?page=2")) == [1]


def test_dismissing_only_item_on_last_page(client, user_id):
    ids = add_notes(16)
    run_sql(
        "INSERT INTO notification_dismissals (user_id, notification_id) VALUES (?, ?)",
        (user_id, ids[0]),
    )
    html = load(client, "?page=2")
    assert shown(html) == newest(16, 2)
    assert "15 total" in html

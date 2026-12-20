"""Evidence for the S (password guessing) and D (login flooding) rows of the threat model:
after too many wrong passwords, the server stops checking passwords for a while.
"""
import sqlite3

import pytest
from fastapi.testclient import TestClient

from server.main import MAX_FAILS_PER_IP, MAX_FAILS_PER_USER_AND_IP, create_app

PASSWORD = "correct horse battery staple"


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "test.db")


@pytest.fixture
def client(db_path):
    c = TestClient(create_app(db_path))
    c.post("/register", json={"username": "alice", "password": PASSWORD})
    c.post("/register", json={"username": "bob", "password": PASSWORD})
    return c


def login(client, username="alice", password=PASSWORD):
    return client.post("/login", json={"username": username, "password": password})


def fail(client, username="alice", times=1):
    for _ in range(times):
        assert login(client, username, "wrong password!!").status_code == 401


def test_blocked_after_too_many_wrong_passwords(client):
    fail(client, times=MAX_FAILS_PER_USER_AND_IP)
    response = login(client, password="another guess!!!")
    assert response.status_code == 429
    assert "Retry-After" in response.headers


def test_even_the_right_password_is_refused_while_blocked(client):
    # Otherwise an attacker could keep guessing and simply ignore the 429 errors.
    fail(client, times=MAX_FAILS_PER_USER_AND_IP)
    assert login(client).status_code == 429


def test_block_ends_after_the_time_window(client, db_path):
    fail(client, times=MAX_FAILS_PER_USER_AND_IP)
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE failed_logins SET attempted_at = 0")  # pretend it was long ago
    assert login(client).status_code == 200


def test_successful_login_resets_the_count(client):
    fail(client, times=MAX_FAILS_PER_USER_AND_IP - 1)
    assert login(client).status_code == 200
    fail(client, times=MAX_FAILS_PER_USER_AND_IP - 1)
    assert login(client).status_code == 200


def test_one_blocked_account_does_not_block_others(client):
    fail(client, "alice", times=MAX_FAILS_PER_USER_AND_IP)
    assert login(client, "bob").status_code == 200


def test_guessing_across_many_accounts_is_also_limited(client):
    # An attacker trying a few passwords on many usernames from one IP address.
    for i in range(MAX_FAILS_PER_IP):
        login(client, f"user{i}", "wrong password!!")
    assert login(client, "bob").status_code == 429

"""Evidence for the S (spoofing) and E (elevation of privilege) rows of the threat model:
only a correct password gives a token, tokens are stored as hashes, and expired or
logged-out tokens stop working.
"""
import sqlite3

import pytest
from fastapi.testclient import TestClient

from server.main import create_app

PASSWORD = "correct horse battery staple"


@pytest.fixture
def db_path(tmp_path):
    # A fresh, empty database file for every test.
    return str(tmp_path / "test.db")


@pytest.fixture
def client(db_path):
    return TestClient(create_app(db_path))


def register(client, username="alice", password=PASSWORD):
    return client.post("/register", json={"username": username, "password": password})


def login(client, username="alice", password=PASSWORD):
    return client.post("/login", json={"username": username, "password": password})


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_register_then_login_gives_a_token(client):
    assert register(client).status_code == 201
    response = login(client)
    assert response.status_code == 200
    assert len(response.json()["token"]) > 30


def test_duplicate_username_is_rejected(client):
    register(client)
    assert register(client).status_code == 409


def test_short_password_is_rejected(client):
    assert register(client, password="short").status_code == 422


def test_wrong_password_and_unknown_user_look_the_same(client):
    register(client)
    wrong_password = login(client, password="wrong password!!")
    unknown_user = login(client, username="nobody")
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json() == unknown_user.json()


def test_sql_injection_in_username_does_not_log_in(client):
    register(client)
    assert login(client, username="alice' OR '1'='1", password="x").status_code == 401


def test_protected_endpoint_needs_a_token(client):
    assert client.get("/me").status_code == 401
    assert client.get("/me", headers=auth("made-up-token")).status_code == 401


def test_token_works_for_its_own_user(client):
    register(client)
    token = login(client).json()["token"]
    response = client.get("/me", headers=auth(token))
    assert response.status_code == 200
    assert response.json() == {"username": "alice"}


def test_logout_makes_the_token_useless(client):
    register(client)
    token = login(client).json()["token"]
    assert client.post("/logout", headers=auth(token)).status_code == 204
    assert client.get("/me", headers=auth(token)).status_code == 401


def test_expired_token_is_rejected(client, db_path):
    register(client)
    token = login(client).json()["token"]
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE sessions SET expires_at = 0")
    assert client.get("/me", headers=auth(token)).status_code == 401


def test_database_never_contains_the_password_or_the_token(client, db_path):
    register(client)
    token = login(client).json()["token"]
    with open(db_path, "rb") as f:
        raw = f.read()
    assert PASSWORD.encode() not in raw
    assert token.encode() not in raw

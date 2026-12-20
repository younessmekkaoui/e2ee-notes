"""Evidence for the I (information disclosure) and E (elevation of privilege) rows of
the threat model: each user can reach only their own notes.

These tests act as an attacker (bob) who is logged in and tries to read or delete
another user's (alice's) notes by guessing note ids.
"""
import base64

import pytest
from fastapi.testclient import TestClient

from server.main import MAX_CIPHERTEXT_CHARS, create_app

PASSWORD = "correct horse battery staple"


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(str(tmp_path / "test.db")))


def login_as(client, username):
    client.post("/register", json={"username": username, "password": PASSWORD})
    token = client.post("/login", json={"username": username, "password": PASSWORD}).json()["token"]
    return {"Authorization": f"Bearer {token}"}


def fake_ciphertext(text):
    # Stand-in for real encrypted data: the server treats it as opaque base64 text.
    return base64.b64encode(text.encode()).decode()


@pytest.fixture
def alice(client):
    return login_as(client, "alice")


@pytest.fixture
def bob(client):
    return login_as(client, "bob")


@pytest.fixture
def alice_note_id(client, alice):
    response = client.post("/notes", json={"ciphertext": fake_ciphertext("alice secret")}, headers=alice)
    assert response.status_code == 201
    return response.json()["id"]


def test_owner_can_read_their_note(client, alice, alice_note_id):
    response = client.get(f"/notes/{alice_note_id}", headers=alice)
    assert response.status_code == 200
    assert response.json()["ciphertext"] == fake_ciphertext("alice secret")


def test_list_shows_only_your_own_notes(client, alice, bob, alice_note_id):
    client.post("/notes", json={"ciphertext": fake_ciphertext("bob note")}, headers=bob)
    bob_ids = [note["id"] for note in client.get("/notes", headers=bob).json()]
    assert alice_note_id not in bob_ids
    assert len(bob_ids) == 1


def test_other_user_cannot_read_a_note(client, bob, alice_note_id):
    assert client.get(f"/notes/{alice_note_id}", headers=bob).status_code == 404


def test_other_user_cannot_delete_a_note(client, alice, bob, alice_note_id):
    assert client.delete(f"/notes/{alice_note_id}", headers=bob).status_code == 404
    # Alice's note must still be there.
    assert client.get(f"/notes/{alice_note_id}", headers=alice).status_code == 200


def test_someone_elses_note_looks_the_same_as_a_missing_note(client, bob, alice_note_id):
    someone_elses = client.get(f"/notes/{alice_note_id}", headers=bob)
    missing = client.get("/notes/999999", headers=bob)
    assert someone_elses.status_code == missing.status_code == 404
    assert someone_elses.json() == missing.json()


def test_guessing_many_ids_finds_nothing(client, bob, alice_note_id):
    for note_id in range(1, 50):
        assert client.get(f"/notes/{note_id}", headers=bob).status_code == 404


def test_notes_need_a_token(client, alice_note_id):
    assert client.get("/notes").status_code == 401
    assert client.get(f"/notes/{alice_note_id}").status_code == 401
    assert client.post("/notes", json={"ciphertext": "AAAA"}).status_code == 401
    assert client.delete(f"/notes/{alice_note_id}").status_code == 401


def test_owner_can_delete_their_note(client, alice, alice_note_id):
    assert client.delete(f"/notes/{alice_note_id}", headers=alice).status_code == 204
    assert client.get(f"/notes/{alice_note_id}", headers=alice).status_code == 404


def test_too_large_note_is_rejected(client, alice):
    huge = "A" * (MAX_CIPHERTEXT_CHARS + 1)
    assert client.post("/notes", json={"ciphertext": huge}, headers=alice).status_code == 422


def test_non_base64_note_is_rejected(client, alice):
    response = client.post("/notes", json={"ciphertext": "plain text with spaces!"}, headers=alice)
    assert response.status_code == 422

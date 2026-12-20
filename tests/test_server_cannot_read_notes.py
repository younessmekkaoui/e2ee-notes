"""The central claim: THE SERVER CANNOT READ USER NOTES.

These tests use the real client code against the real server code, then look at
everything the server ever received and everything it stored on disk.
"""
import sqlite3

import pytest
from fastapi.testclient import TestClient

from client.api import NotesClient
from client.crypto import CryptoError, generate_key
from server.main import create_app

PASSWORD = "correct horse battery staple"
SECRET = "Meet at the old library at 9pm - code word PELICAN"


class RecordingHttp:
    """Passes requests to the server and keeps a copy of everything sent to it."""

    def __init__(self, http):
        self.http = http
        self.sent = []

    def _record(self, method, url, kwargs):
        self.sent.append(f"{method} {url} {kwargs}")

    def get(self, url, **kwargs):
        self._record("GET", url, kwargs)
        return self.http.get(url, **kwargs)

    def post(self, url, **kwargs):
        self._record("POST", url, kwargs)
        return self.http.post(url, **kwargs)

    def delete(self, url, **kwargs):
        self._record("DELETE", url, kwargs)
        return self.http.delete(url, **kwargs)


@pytest.fixture
def setup(tmp_path):
    db_path = tmp_path / "server.db"
    http = RecordingHttp(TestClient(create_app(str(db_path))))
    key = generate_key()
    client = NotesClient(http, key)
    client.register("alice", PASSWORD)
    client.login("alice", PASSWORD)
    note_id = client.add_note(SECRET)
    return {"db_path": db_path, "http": http, "key": key, "client": client, "note_id": note_id}


def test_user_can_read_their_own_note(setup):
    assert setup["client"].read_note(setup["note_id"]) == SECRET
    assert [n["text"] for n in setup["client"].list_notes()] == [SECRET]


def test_note_text_is_not_in_the_database_file(setup):
    raw = setup["db_path"].read_bytes()
    assert SECRET.encode() not in raw
    assert b"PELICAN" not in raw


def test_note_text_was_never_sent_to_the_server(setup):
    everything_sent = "\n".join(setup["http"].sent)
    assert "PELICAN" not in everything_sent


def test_encryption_key_was_never_sent_to_the_server(setup):
    import base64
    everything_sent = "\n".join(setup["http"].sent)
    assert base64.b64encode(setup["key"]).decode() not in everything_sent
    assert setup["key"].hex() not in everything_sent
    assert str(setup["key"]) not in everything_sent


def test_server_side_change_to_a_note_is_detected(setup):
    # Simulate a dishonest server that edits the stored ciphertext.
    with sqlite3.connect(setup["db_path"]) as conn:
        (ciphertext,) = conn.execute("SELECT ciphertext FROM notes").fetchone()
        changed = ("B" if ciphertext[10] != "B" else "C").join([ciphertext[:10], ciphertext[11:]])
        conn.execute("UPDATE notes SET ciphertext = ?", (changed,))
    with pytest.raises(CryptoError):
        setup["client"].read_note(setup["note_id"])

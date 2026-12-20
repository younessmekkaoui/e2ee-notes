"""Talks to the server. Notes are encrypted before they are sent and decrypted after
they are received, so only ciphertext ever leaves this computer.

`http` is any object with httpx-style .get/.post/.delete methods: a real httpx.Client
in normal use, or FastAPI's TestClient in the tests.
"""
from client.crypto import decrypt_note, encrypt_note


class NotesClient:
    def __init__(self, http, key: bytes, token: str | None = None):
        self.http = http
        self.key = key
        self.token = token

    def _auth(self) -> dict:
        if not self.token:
            raise RuntimeError("Not logged in.")
        return {"Authorization": f"Bearer {self.token}"}

    @staticmethod
    def _check(response, expected: int):
        if response.status_code != expected:
            raise RuntimeError(f"Server error {response.status_code}: {response.text}")
        return response

    def register(self, username: str, password: str) -> None:
        r = self.http.post("/register", json={"username": username, "password": password})
        self._check(r, 201)

    def login(self, username: str, password: str) -> str:
        r = self.http.post("/login", json={"username": username, "password": password})
        self.token = self._check(r, 200).json()["token"]
        return self.token

    def logout(self) -> None:
        self._check(self.http.post("/logout", headers=self._auth()), 204)
        self.token = None

    def add_note(self, text: str) -> int:
        body = {"ciphertext": encrypt_note(self.key, text)}
        r = self.http.post("/notes", json=body, headers=self._auth())
        return self._check(r, 201).json()["id"]

    def list_notes(self) -> list[dict]:
        r = self._check(self.http.get("/notes", headers=self._auth()), 200)
        return [{"id": n["id"], "created_at": n["created_at"],
                 "text": decrypt_note(self.key, n["ciphertext"])} for n in r.json()]

    def read_note(self, note_id: int) -> str:
        r = self._check(self.http.get(f"/notes/{note_id}", headers=self._auth()), 200)
        return decrypt_note(self.key, r.json()["ciphertext"])

    def delete_note(self, note_id: int) -> None:
        self._check(self.http.delete(f"/notes/{note_id}", headers=self._auth()), 204)

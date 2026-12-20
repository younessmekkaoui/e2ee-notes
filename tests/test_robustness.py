"""Robustness checks added after the OWASP ZAP scan (docs/evidence/zap-report).

ZAP sent unusual input that made the server answer "500 Internal Server Error".
These tests reproduce that input and check the server now answers cleanly.
"""
import pytest
from fastapi.testclient import TestClient

from server.main import create_app

JSON = {"Content-Type": "application/json"}


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(str(tmp_path / "test.db")))


def test_invalid_unicode_in_password_gives_422_not_500(client):
    # "\ud800" is a lone surrogate: not a valid character in UTF-8 text.
    body = '{"username": "abc", "password": "\\ud800 aaaaaaaaaaaa"}'
    assert client.post("/register", content=body, headers=JSON).status_code == 422


def test_invalid_unicode_in_login_gives_422_not_500(client):
    body = '{"username": "\\ud800", "password": "x"}'
    assert client.post("/login", content=body, headers=JSON).status_code == 422


def test_broken_json_gives_422_not_500(client):
    assert client.post("/login", content='{"username": ', headers=JSON).status_code == 422


def test_rejected_password_is_not_echoed_back(client):
    response = client.post("/register", json={"username": "abc", "password": "TooShort!"})
    assert response.status_code == 422
    assert "TooShort!" not in response.text


def test_security_headers_are_present(client):
    headers = client.get("/openapi.json").headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert headers["Cache-Control"] == "no-store"



@pytest.fixture
def live_server(tmp_path):
    """Run the real server (uvicorn) in a background thread, like in production."""
    import socket
    import threading
    import time

    import uvicorn

    with socket.socket() as s:  # ask the OS for a free port
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    app = create_app(str(tmp_path / "live.db"))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="critical"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=5)


def test_many_requests_at_the_same_time_all_succeed(live_server):
    # Found while checking the ZAP results: under parallel requests the server
    # crashed with "SQLite objects created in a thread can only be used in that same thread".
    from concurrent.futures import ThreadPoolExecutor

    import httpx

    password = "correct horse battery staple"
    httpx.post(f"{live_server}/register", json={"username": "alice", "password": password})
    token = httpx.post(f"{live_server}/login",
                       json={"username": "alice", "password": password}).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}

    def save_note(_):
        return httpx.post(f"{live_server}/notes", json={"ciphertext": "QUFB"},
                          headers=headers, timeout=30).status_code

    with ThreadPoolExecutor(max_workers=20) as pool:
        codes = list(pool.map(save_note, range(100)))
    assert codes == [201] * 100

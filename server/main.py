"""The API server (FastAPI).

Run it with:
    uvicorn server.main:create_default_app --factory --reload
Then open http://127.0.0.1:8000/docs in a browser.
"""
import json
import os
import sqlite3
import time

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from server.auth import DUMMY_HASH, hash_password, hash_token, new_token, verify_password
from server.db import connect, init_db

SESSION_SECONDS = 60 * 60  # tokens expire after 1 hour
MAX_CIPHERTEXT_CHARS = 100_000  # limits note size (denial of service)

# Login rate limiting (slows down password guessing):
RATE_WINDOW_SECONDS = 15 * 60       # look at the last 15 minutes
MAX_FAILS_PER_USER_AND_IP = 5       # wrong passwords for one account from one IP address
MAX_FAILS_PER_IP = 20               # wrong passwords from one IP address, all accounts

# Reads the "Authorization: Bearer <token>" header and adds an "Authorize" button to /docs.
bearer = HTTPBearer(auto_error=False)


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_]+$")
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    username: str = Field(max_length=32)
    password: str = Field(max_length=128)


class NoteIn(BaseModel):
    # The server only checks that this looks like base64 text. It cannot read it.
    ciphertext: str = Field(min_length=1, max_length=MAX_CIPHERTEXT_CHARS, pattern=r"^[A-Za-z0-9+/=]+$")


def create_app(db_path: str) -> FastAPI:
    """Build the app using the given database file. Tests pass a temporary file."""
    init_db(db_path)
    app = FastAPI(title="e2ee-notes")

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        """Answer 422 for bad input WITHOUT copying the input back into the response.

        FastAPI's default answer repeats the rejected input, which can include a password.
        Found by OWASP ZAP: unusual characters in that echoed input crashed the error
        response itself (500 Internal Server Error).
        """
        errors = [{"loc": [str(part) for part in e.get("loc", [])], "msg": str(e.get("msg", ""))}
                  for e in exc.errors()]
        # ensure_ascii=True turns any unusual character into a safe \uXXXX escape.
        return Response(json.dumps({"detail": errors}, ensure_ascii=True),
                        status_code=422, media_type="application/json")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        """Extra HTTP headers on every response (suggested by the OWASP ZAP scan)."""
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"         # no content-type guessing
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"  # other sites cannot embed responses
        response.headers["Cache-Control"] = "no-store"                 # do not cache notes or tokens
        return response

    def get_db():
        conn = connect(db_path)
        try:
            yield conn
        finally:
            conn.close()

    def current_session(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
        db: sqlite3.Connection = Depends(get_db),
    ) -> dict:
        """Check the bearer token. Reject if missing, unknown or expired."""
        if credentials is None:
            raise HTTPException(status_code=401, detail="Not logged in")
        token_hash = hash_token(credentials.credentials)
        row = db.execute(
            "SELECT user_id, expires_at FROM sessions WHERE token_hash = ?", (token_hash,)
        ).fetchone()
        if row is None or row["expires_at"] < time.time():
            raise HTTPException(status_code=401, detail="Not logged in")
        return {"user_id": row["user_id"], "token_hash": token_hash}

    @app.post("/register", status_code=201)
    def register(body: RegisterRequest, db: sqlite3.Connection = Depends(get_db)):
        try:
            with db:  # commits on success
                db.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (body.username, hash_password(body.password)),
                )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Username already taken")
        return {"username": body.username}

    @app.post("/login")
    def login(body: LoginRequest, request: Request, db: sqlite3.Connection = Depends(get_db)):
        ip = request.client.host if request.client else "unknown"
        now = int(time.time())
        since = now - RATE_WINDOW_SECONDS

        # 1. Refuse early if there have been too many recent failures.
        #    This happens BEFORE checking the password, so a blocked attacker learns nothing.
        fails_user_ip = db.execute(
            "SELECT COUNT(*) FROM failed_logins WHERE ip = ? AND username = ? AND attempted_at > ?",
            (ip, body.username, since),
        ).fetchone()[0]
        fails_ip = db.execute(
            "SELECT COUNT(*) FROM failed_logins WHERE ip = ? AND attempted_at > ?", (ip, since)
        ).fetchone()[0]
        if fails_user_ip >= MAX_FAILS_PER_USER_AND_IP or fails_ip >= MAX_FAILS_PER_IP:
            raise HTTPException(
                status_code=429,
                detail="Too many failed login attempts. Try again later.",
                headers={"Retry-After": str(RATE_WINDOW_SECONDS)},
            )

        # 2. Check the password.
        row = db.execute(
            "SELECT id, password_hash FROM users WHERE username = ?", (body.username,)
        ).fetchone()
        stored_hash = row["password_hash"] if row else DUMMY_HASH
        password_ok = verify_password(stored_hash, body.password)
        if row is None or not password_ok:
            with db:
                db.execute(
                    "INSERT INTO failed_logins (ip, username, attempted_at) VALUES (?, ?, ?)",
                    (ip, body.username, now),
                )
            # Same message for "no such user" and "wrong password".
            raise HTTPException(status_code=401, detail="Invalid username or password")

        # 3. Success: clear this account's failures from this IP, and create a session.
        token = new_token()
        with db:
            db.execute("DELETE FROM failed_logins WHERE ip = ? AND username = ?", (ip, body.username))
            db.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                (hash_token(token), row["id"], now + SESSION_SECONDS),
            )
        return {"token": token, "expires_in": SESSION_SECONDS}

    @app.post("/logout", status_code=204)
    def logout(session: dict = Depends(current_session), db: sqlite3.Connection = Depends(get_db)):
        with db:
            db.execute("DELETE FROM sessions WHERE token_hash = ?", (session["token_hash"],))

    @app.get("/me")
    def me(session: dict = Depends(current_session), db: sqlite3.Connection = Depends(get_db)):
        row = db.execute("SELECT username FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        return {"username": row["username"]}

    # ---- Notes -------------------------------------------------------------
    # Every query includes "user_id = ?" so a user can only ever touch their own notes.
    # A note that belongs to someone else gives 404, the same as a note that does
    # not exist, so other users cannot even learn which note ids exist.

    @app.post("/notes", status_code=201)
    def create_note(body: NoteIn, session: dict = Depends(current_session),
                    db: sqlite3.Connection = Depends(get_db)):
        with db:
            cursor = db.execute(
                "INSERT INTO notes (user_id, ciphertext, created_at) VALUES (?, ?, ?)",
                (session["user_id"], body.ciphertext, int(time.time())),
            )
        return {"id": cursor.lastrowid}

    @app.get("/notes")
    def list_notes(session: dict = Depends(current_session),
                   db: sqlite3.Connection = Depends(get_db)):
        rows = db.execute(
            "SELECT id, ciphertext, created_at FROM notes WHERE user_id = ? ORDER BY id",
            (session["user_id"],),
        ).fetchall()
        return [dict(row) for row in rows]

    @app.get("/notes/{note_id}")
    def get_note(note_id: int, session: dict = Depends(current_session),
                 db: sqlite3.Connection = Depends(get_db)):
        row = db.execute(
            "SELECT id, ciphertext, created_at FROM notes WHERE id = ? AND user_id = ?",
            (note_id, session["user_id"]),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Note not found")
        return dict(row)

    @app.delete("/notes/{note_id}", status_code=204)
    def delete_note(note_id: int, session: dict = Depends(current_session),
                    db: sqlite3.Connection = Depends(get_db)):
        with db:
            cursor = db.execute(
                "DELETE FROM notes WHERE id = ? AND user_id = ?",
                (note_id, session["user_id"]),
            )
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Note not found")

    return app


def create_default_app() -> FastAPI:
    """Used by uvicorn. The database file is notes.db unless NOTES_DB is set."""
    return create_app(os.environ.get("NOTES_DB", "notes.db"))

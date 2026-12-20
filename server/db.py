"""SQLite database setup.

All queries in this project use `?` placeholders (parameterised queries),
never string formatting, so user input cannot change the SQL (prevents SQL injection).
Docs: https://docs.python.org/3/library/sqlite3.html
"""
import sqlite3
from contextlib import closing

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    ciphertext TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS failed_logins (
    ip           TEXT    NOT NULL,
    username     TEXT    NOT NULL,
    attempted_at INTEGER NOT NULL
);
"""


def connect(path: str) -> sqlite3.Connection:
    """Open a connection. Rows can be read by column name, e.g. row["username"]."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(path: str) -> None:
    """Create the tables if they do not exist yet."""
    with closing(connect(path)) as conn:
        conn.executescript(SCHEMA)

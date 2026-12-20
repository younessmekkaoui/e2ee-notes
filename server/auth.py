"""Password hashing and session tokens for the server.

Passwords: argon2-cffi's PasswordHasher (Argon2id). We never write our own hashing.
Docs: https://argon2-cffi.readthedocs.io/
Tokens: random values from Python's `secrets` module, stored only as SHA-256 hashes.
Docs: https://docs.python.org/3/library/secrets.html
"""
import hashlib
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    """Return an Argon2id hash. A random salt is created and stored inside the result."""
    return _hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    """Return True if the password matches the stored hash, otherwise False."""
    try:
        return _hasher.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


# Used when a username does not exist, so a failed login takes about the same
# time whether or not the user exists (makes it harder to discover usernames).
DUMMY_HASH = hash_password("dummy password, never matches a real login")


def new_token() -> str:
    """Return a new random session token (32 random bytes, URL-safe text)."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Return the SHA-256 hash of a token. Only this hash is stored in the database."""
    return hashlib.sha256(token.encode()).hexdigest()

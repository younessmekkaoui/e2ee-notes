"""Password hashing for the server.

We use argon2-cffi's PasswordHasher (Argon2id) and never write our own hashing.
Docs: https://argon2-cffi.readthedocs.io/
"""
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

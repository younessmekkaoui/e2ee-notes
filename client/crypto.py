"""All cryptography in this project lives in this file, and it only calls PyNaCl.
We never write our own cryptography.

PyNaCl SecretBox docs: https://pynacl.readthedocs.io/en/latest/secret/
SecretBox = XSalsa20 encryption + Poly1305 authentication. Encrypting picks a random
24-byte nonce and puts it at the start of the output, so we only store one value.
"""
import base64
from pathlib import Path

import nacl.utils
from nacl.exceptions import CryptoError
from nacl.secret import SecretBox

__all__ = ["CryptoError", "generate_key", "save_key", "load_key", "encrypt_note", "decrypt_note"]


def generate_key() -> bytes:
    """Return a new random 32-byte key. It is NOT derived from the login password."""
    return nacl.utils.random(SecretBox.KEY_SIZE)


def save_key(path: Path, key: bytes) -> None:
    """Write the key to a file. Refuses to overwrite: losing a key means losing the notes."""
    path = Path(path)
    if path.exists():
        raise FileExistsError(f"A key file already exists at {path}; not overwriting it.")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(base64.b64encode(key).decode())


def load_key(path: Path) -> bytes:
    key = base64.b64decode(Path(path).read_text().strip())
    if len(key) != SecretBox.KEY_SIZE:
        raise ValueError("Key file is damaged: wrong key length.")
    return key


def encrypt_note(key: bytes, text: str) -> str:
    """Encrypt text and return base64 text that is safe to send to the server."""
    encrypted = SecretBox(key).encrypt(text.encode("utf-8"))  # nonce + ciphertext
    return base64.b64encode(encrypted).decode()


def decrypt_note(key: bytes, ciphertext_b64: str) -> str:
    """Decrypt a note. Raises CryptoError if the data was changed or the key is wrong."""
    return SecretBox(key).decrypt(base64.b64decode(ciphertext_b64)).decode("utf-8")

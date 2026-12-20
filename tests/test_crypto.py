"""Evidence for the T (tampering) row and for "the key is random and stays on the client"."""
import base64

import pytest

from client.crypto import CryptoError, decrypt_note, encrypt_note, generate_key, load_key, save_key

TEXT = "my secret note"


def test_encrypt_then_decrypt_gives_the_original_text():
    key = generate_key()
    assert decrypt_note(key, encrypt_note(key, TEXT)) == TEXT


def test_ciphertext_does_not_contain_the_text():
    ciphertext = encrypt_note(generate_key(), TEXT)
    assert TEXT not in ciphertext
    assert TEXT.encode() not in base64.b64decode(ciphertext)


def test_same_text_encrypts_differently_each_time():
    # A new random nonce each time, so equal notes do not look equal on the server.
    key = generate_key()
    assert encrypt_note(key, TEXT) != encrypt_note(key, TEXT)


def test_wrong_key_cannot_decrypt():
    ciphertext = encrypt_note(generate_key(), TEXT)
    with pytest.raises(CryptoError):
        decrypt_note(generate_key(), ciphertext)


def test_changed_ciphertext_is_detected():
    key = generate_key()
    raw = bytearray(base64.b64decode(encrypt_note(key, TEXT)))
    raw[-1] ^= 1  # flip one bit
    with pytest.raises(CryptoError):
        decrypt_note(key, base64.b64encode(bytes(raw)).decode())


def test_keys_are_random():
    assert generate_key() != generate_key()


def test_key_file_round_trip_and_no_overwrite(tmp_path):
    path = tmp_path / "key"
    key = generate_key()
    save_key(path, key)
    assert load_key(path) == key
    with pytest.raises(FileExistsError):
        save_key(path, generate_key())
    assert load_key(path) == key
